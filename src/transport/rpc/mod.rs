pub mod service;

pub use service::XAuthCoreService;

use crate::protocol::{
    AuthStepRequest, CoreCommand, EndSessionRequest, EventType, ForcePasswordChangeRequest,
    OAuthRevokeRequest, OAuthTokenRequest, PlayerInfoRequest, PluginEvent, ServiceError,
    SessionRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{info, warn};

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
    loop {
        let (stream, _) = listener.accept().await?;
        let core_clone = core.clone();
        tokio::spawn(async move {
            handle_connection(stream, core_clone).await;
        });
    }
}

async fn handle_connection(stream: TcpStream, core: XAuthCoreService) {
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

    let mut local_cmd_tx = Some(cmd_tx);
    let mut registered_server_id: Option<String> = None;
    let mut lines = BufReader::new(read_half).lines();

    while let Ok(Some(line)) = lines.next_line().await {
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
                if event.r#type == EventType::ServerStart as i32 && registered_server_id.is_none() {
                    if let Some(sender) = local_cmd_tx.take() {
                        let id = event.server_id.clone();
                        core.clients.write().await.insert(id.clone(), sender);
                        registered_server_id = Some(id.clone());
                        info!("Registered NDJSON-RPC streaming channel for server: {}", id);
                    }
                } else if event.r#type == EventType::ServerStop as i32 {
                    core.clients.write().await.remove(&event.server_id);
                    if registered_server_id.as_deref() == Some(event.server_id.as_str()) {
                        registered_server_id = None;
                    }
                    info!(
                        "Server stopped, unregistered NDJSON-RPC channel: {}",
                        event.server_id
                    );
                }

                if event.r#type == EventType::ScopeDataResponse as i32 {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&event.payload) {
                        let has_data = parsed
                            .get("data")
                            .and_then(Value::as_object)
                            .is_some_and(|obj| !obj.is_empty());
                        if has_data {
                            if let Some(req_id) = parsed["request_id"].as_str() {
                                if let Some(sender) =
                                    core.pending_scope_requests.write().await.remove(req_id)
                                {
                                    let _ = sender.send(event.payload.clone());
                                }
                            }
                        }
                    }
                }
            }
            ClientMessage::Request { id, method, params } => {
                let core_clone = core.clone();
                let resp_tx = out_tx.clone();
                tokio::spawn(async move {
                    let response = dispatch_request(&core_clone, id, &method, params).await;
                    if let Ok(encoded) = serde_json::to_string(&response) {
                        let _ = resp_tx.send(encoded).await;
                    }
                });
            }
        }
    }

    if let Some(id) = registered_server_id {
        core.clients.write().await.remove(&id);
        info!(
            "Unregistered NDJSON-RPC streaming channel for server: {}",
            id
        );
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
