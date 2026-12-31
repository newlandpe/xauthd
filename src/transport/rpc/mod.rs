pub mod service;

pub use service::XAuthCoreService;

use crate::console::Dashboard;
use crate::protocol::{
    constant_time_eq, AuthStepRequest, BindProxySessionRequest, ClientEntry, CoreCommand,
    EndSessionRequest, EventType, ForcePasswordChangeRequest, ManageAccountRequest,
    OAuthRevokeRequest, OAuthTokenRequest, PlayerInfoRequest, PluginEvent, ProxySessionRequest,
    ServiceError, SessionRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{info, warn};

const MAX_RPC_LINE_BYTES: usize = 256 * 1024;
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ClientMessage {
    Request {
        id: u64,
        method: String,
        #[serde(default)]
        params: Value,
    },
    Event {
        event: PluginEvent,
    },
}

#[derive(Debug, Serialize)]
struct RpcError {
    code: i32,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ServerMessage {
    Result { id: u64, result: Value },
    Error { id: u64, error: RpcError },
    Command { command: CoreCommand },
}

pub async fn serve(listener: TcpListener, core: XAuthCoreService) -> io::Result<()> {
    serve_with_dashboard(listener, core, None).await
}

pub async fn serve_with_dashboard(
    listener: TcpListener,
    core: XAuthCoreService,
    dashboard: Option<Dashboard>,
) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let core_clone = core.clone();
        let dashboard = dashboard.clone();
        tokio::spawn(async move {
            handle_connection(stream, core_clone, dashboard).await;
        });
    }
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NDJSON-RPC line exceeds maximum allowed length",
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        }

        if buf.len() + available.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NDJSON-RPC line exceeds maximum allowed length",
            ));
        }

        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn secret_matches(expected: &str, candidate: Option<&str>) -> bool {
    match candidate {
        Some(value) => constant_time_eq(expected.as_bytes(), value.as_bytes()),
        None => false,
    }
}

async fn handle_connection(
    stream: TcpStream,
    core: XAuthCoreService,
    dashboard: Option<Dashboard>,
) {
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();

    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let writer = tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if write_half.write_all(b"\n").await.is_err() {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
    });

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<CoreCommand>(100);
    let cmd_out_tx = out_tx.clone();
    let forwarder = tokio::spawn(async move {
        while let Some(command) = cmd_rx.recv().await {
            if let Ok(line) = serde_json::to_string(&ServerMessage::Command { command }) {
                if cmd_out_tx.send(line).await.is_err() {
                    break;
                }
            }
        }
    });

    let required_secret = core
        .settings()
        .network
        .effective_rpc_secret()
        .map(str::to_owned);
    let mut authenticated = required_secret.is_none();
    let mut local_cmd_tx = Some(cmd_tx);
    let mut registered_server_id: Option<String> = None;
    let mut reader = BufReader::new(read_half);

    loop {
        let line = match read_line_limited(&mut reader, MAX_RPC_LINE_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => {
                warn!("Closing NDJSON-RPC connection {}: {}", conn_id, e);
                break;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg = match serde_json::from_str::<ClientMessage>(trimmed) {
            Ok(msg) => msg,
            Err(e) => {
                warn!("Ignored malformed NDJSON-RPC message: {}", e);
                continue;
            }
        };

        match msg {
            ClientMessage::Event { event } => {
                if !authenticated {
                    if event.r#type == EventType::ServerStart as i32 {
                        let candidate = serde_json::from_str::<Value>(&event.payload)
                            .ok()
                            .and_then(|v| {
                                v.get("secret").and_then(Value::as_str).map(str::to_owned)
                            });
                        if let Some(expected) = required_secret.as_deref() {
                            if secret_matches(expected, candidate.as_deref()) {
                                authenticated = true;
                            } else {
                                warn!(
                                    "Rejected unauthenticated SERVER_START from server_id='{}' (conn {})",
                                    event.server_id, conn_id
                                );
                                continue;
                            }
                        }
                    } else {
                        continue;
                    }
                }

                if event.r#type == EventType::ServerStart as i32
                    && registered_server_id.is_none()
                    && !event.server_id.is_empty()
                {
                    if let Some(sender) = local_cmd_tx.take() {
                        let id = event.server_id.clone();
                        core.clients
                            .write()
                            .await
                            .insert(id.clone(), ClientEntry { conn_id, sender });
                        registered_server_id = Some(id.clone());
                        if let Some(dashboard) = &dashboard {
                            dashboard.server_connected(&id);
                        }
                        info!(
                            "Registered NDJSON-RPC streaming channel for server: {} (conn {})",
                            id, conn_id
                        );
                    }
                } else if event.r#type == EventType::ServerStop as i32
                    && registered_server_id.as_deref() == Some(event.server_id.as_str())
                {
                    let mut clients = core.clients.write().await;
                    if clients
                        .get(&event.server_id)
                        .is_some_and(|entry| entry.conn_id == conn_id)
                    {
                        clients.remove(&event.server_id);
                    }
                    registered_server_id = None;
                    if let Some(dashboard) = &dashboard {
                        dashboard.server_disconnected(&event.server_id);
                    }
                    info!(
                        "Server stopped, unregistered NDJSON-RPC channel: {} (conn {})",
                        event.server_id, conn_id
                    );
                }

                if event.r#type == EventType::ScopeDataResponse as i32 {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&event.payload) {
                        if let Some(req_id) = parsed.get("request_id").and_then(Value::as_str) {
                            let responder = registered_server_id
                                .as_deref()
                                .unwrap_or(event.server_id.as_str())
                                .to_owned();
                            let completed_notify = {
                                let mut pending_map = core.pending_scope_requests.write().await;
                                if let Some(pending) = pending_map.get_mut(req_id) {
                                    if let Some(data_obj) =
                                        parsed.get("data").and_then(Value::as_object)
                                    {
                                        for (key, value) in data_obj {
                                            if !value.is_null() {
                                                pending
                                                    .merged_data
                                                    .entry(key.clone())
                                                    .or_insert_with(|| value.clone());
                                            }
                                        }
                                    }

                                    pending.responded_servers.insert(responder);

                                    let all_scopes_resolved = !pending.requested_scopes.is_empty()
                                        && pending
                                            .requested_scopes
                                            .iter()
                                            .all(|scope| pending.merged_data.contains_key(scope));
                                    let all_servers_replied = !pending.expected_servers.is_empty()
                                        && pending
                                            .expected_servers
                                            .iter()
                                            .all(|srv| pending.responded_servers.contains(srv));

                                    if all_scopes_resolved || all_servers_replied {
                                        pending_map.remove(req_id).and_then(|mut entry| {
                                            entry.notify.take().map(|tx| (tx, entry.merged_data))
                                        })
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };

                            if let Some((tx, merged_data)) = completed_notify {
                                let _ = tx.send(merged_data);
                            }
                        }
                    }
                }
            }
            ClientMessage::Request { id, method, params } => {
                if method == "Authenticate" {
                    let started = Instant::now();
                    let response = match required_secret.as_deref() {
                        None => {
                            authenticated = true;
                            ServerMessage::Result {
                                id,
                                result: json!({ "authenticated": true }),
                            }
                        }
                        Some(expected) => {
                            let candidate = params.get("secret").and_then(Value::as_str);
                            if secret_matches(expected, candidate) {
                                authenticated = true;
                                ServerMessage::Result {
                                    id,
                                    result: json!({ "authenticated": true }),
                                }
                            } else {
                                ServerMessage::Error {
                                    id,
                                    error: RpcError {
                                        code: ServiceError::CODE_UNAUTHENTICATED,
                                        message: "Invalid RPC secret".to_string(),
                                    },
                                }
                            }
                        }
                    };
                    if let Ok(encoded) = serde_json::to_string(&response) {
                        let _ = out_tx.send(encoded).await;
                    }
                    if let Some(dashboard) = &dashboard {
                        dashboard.record_rpc_from(
                            registered_server_id.as_deref(),
                            &method,
                            matches!(response, ServerMessage::Result { .. }),
                            started.elapsed(),
                        );
                    }
                    continue;
                }

                // A fingerprint is public. Only authenticated backends can assert
                // that it came from a trusted proxy connection.
                let proxy_request =
                    matches!(method.as_str(), "BindProxySession" | "ResumeProxySession")
                        || (method == "EndSession" && params.get("connection_id").is_some());
                if !authenticated || (proxy_request && required_secret.is_none()) {
                    let response = ServerMessage::Error {
                        id,
                        error: RpcError {
                            code: ServiceError::CODE_UNAUTHENTICATED,
                            message: "RPC authentication required".to_string(),
                        },
                    };
                    if let Ok(encoded) = serde_json::to_string(&response) {
                        let _ = out_tx.send(encoded).await;
                    }
                    if let Some(dashboard) = &dashboard {
                        dashboard.record_rpc_from(
                            registered_server_id.as_deref(),
                            &method,
                            false,
                            std::time::Duration::ZERO,
                        );
                    }
                    continue;
                }

                let core_clone = core.clone();
                let resp_tx = out_tx.clone();
                let dashboard = dashboard.clone();
                let method_for_dashboard = method.clone();
                let server_id_for_dashboard = registered_server_id.clone();
                tokio::spawn(async move {
                    let started = Instant::now();
                    let response = dispatch_request(&core_clone, id, &method, params).await;
                    if let Some(dashboard) = dashboard {
                        dashboard.record_rpc_from(
                            server_id_for_dashboard.as_deref(),
                            &method_for_dashboard,
                            matches!(response, ServerMessage::Result { .. }),
                            started.elapsed(),
                        );
                    }
                    if let Ok(encoded) = serde_json::to_string(&response) {
                        let _ = resp_tx.send(encoded).await;
                    }
                });
            }
        }
    }

    if let Some(id) = registered_server_id {
        let mut clients = core.clients.write().await;
        if clients
            .get(&id)
            .is_some_and(|entry| entry.conn_id == conn_id)
        {
            clients.remove(&id);
            if let Some(dashboard) = &dashboard {
                dashboard.server_disconnected(&id);
            }
            info!(
                "Unregistered NDJSON-RPC streaming channel for server: {} (conn {})",
                id, conn_id
            );
        }
    }

    drop(out_tx);
    forwarder.abort();
    let _ = writer.await;
}

async fn dispatch_request(
    core: &XAuthCoreService,
    id: u64,
    method: &str,
    params: Value,
) -> ServerMessage {
    match method {
        "ProcessAuthStep" => match serde_json::from_value::<AuthStepRequest>(params) {
            Ok(req) => to_message(id, core.process_auth_step(req).await),
            Err(e) => invalid_params(id, e),
        },
        "BindProxySession" => match serde_json::from_value::<BindProxySessionRequest>(params) {
            Ok(req) => to_message(id, core.bind_proxy_session(req).await),
            Err(e) => invalid_params(id, e),
        },
        "ResumeProxySession" => match serde_json::from_value::<ProxySessionRequest>(params) {
            Ok(req) => to_message(id, core.resume_proxy_session(req).await),
            Err(e) => invalid_params(id, e),
        },
        "EndSession" if params.get("connection_id").is_some() => {
            match serde_json::from_value::<ProxySessionRequest>(params) {
                Ok(req) => to_message(id, core.end_proxy_session(req).await),
                Err(e) => invalid_params(id, e),
            }
        }
        "ValidateSession" => match serde_json::from_value::<SessionRequest>(params) {
            Ok(req) => to_message(id, core.validate_session(req).await),
            Err(e) => invalid_params(id, e),
        },
        "EndSession" => match serde_json::from_value::<EndSessionRequest>(params) {
            Ok(req) => to_message(id, core.end_session(req).await),
            Err(e) => invalid_params(id, e),
        },
        "GetPlayerInfo" => match serde_json::from_value::<PlayerInfoRequest>(params) {
            Ok(req) => to_message(id, core.get_player_info(req).await),
            Err(e) => invalid_params(id, e),
        },
        "ForcePasswordChange" => match serde_json::from_value::<ForcePasswordChangeRequest>(params)
        {
            Ok(req) => to_message(id, core.force_password_change(req).await),
            Err(e) => invalid_params(id, e),
        },
        "ManageAccount" => match serde_json::from_value::<ManageAccountRequest>(params) {
            Ok(req) => to_message(id, core.manage_account(req).await),
            Err(e) => invalid_params(id, e),
        },
        "GenerateOAuthToken" => match serde_json::from_value::<OAuthTokenRequest>(params) {
            Ok(req) => to_message(id, core.generate_oauth_token(req).await),
            Err(e) => invalid_params(id, e),
        },
        "RevokeOAuthToken" => match serde_json::from_value::<OAuthRevokeRequest>(params) {
            Ok(req) => to_message(id, core.revoke_oauth_token(req).await),
            Err(e) => invalid_params(id, e),
        },
        _ => ServerMessage::Error {
            id,
            error: RpcError {
                code: ServiceError::CODE_UNIMPLEMENTED,
                message: format!("Unsupported RPC method: {}", method),
            },
        },
    }
}

fn to_message<T: Serialize>(id: u64, result: Result<T, ServiceError>) -> ServerMessage {
    match result {
        Ok(value) => match serde_json::to_value(value) {
            Ok(json) => ServerMessage::Result { id, result: json },
            Err(e) => ServerMessage::Error {
                id,
                error: RpcError {
                    code: ServiceError::CODE_INTERNAL,
                    message: e.to_string(),
                },
            },
        },
        Err(err) => ServerMessage::Error {
            id,
            error: RpcError {
                code: err.code,
                message: err.message,
            },
        },
    }
}

fn invalid_params(id: u64, error: serde_json::Error) -> ServerMessage {
    ServerMessage::Error {
        id,
        error: RpcError {
            code: ServiceError::CODE_INVALID_ARGUMENT,
            message: format!("Invalid parameters: {}", error),
        },
    }
}
