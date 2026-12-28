mod common;

use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use xauth_core::protocol::{CommandType, CoreCommand, EventType, PendingScopeRequest};
use xauth_core::transport::rpc::XAuthCoreService;

async fn send_json(stream: &mut tokio::net::tcp::OwnedWriteHalf, value: Value) {
    let mut line = serde_json::to_string(&value).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_json(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
) -> Value {
    let line = lines.next_line().await.unwrap().unwrap();
    serde_json::from_str(&line).unwrap()
}

#[tokio::test]
async fn rpc_auth_flow_and_scope_round_trip() {
    let db = common::setup_test_db().await;
    let mut raw_settings = (*common::get_test_settings()).clone();
    raw_settings.auth_flow.register_chain = vec!["register".to_string()];
    let settings = Arc::new(raw_settings);
    let rsa_key = Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
        &settings.jwt.rsa_private_key_path,
    ));
    let core = XAuthCoreService::new(db, settings, rsa_key).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let core_for_server = core.clone();
    let server_task = tokio::spawn(async move {
        let _ = xauth_core::transport::rpc::serve(listener, core_for_server).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut lines = BufReader::new(read_half).lines();

    // 1. Register streaming channel
    send_json(
        &mut write_half,
        json!({
            "event": {
                "server_id": "pmmp-test",
                "type": EventType::ServerStart as i32
            }
        }),
    )
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(core.clients.read().await.contains_key("pmmp-test"));

    // 2. ProcessAuthStep init -> register -> ValidateSession -> GetPlayerInfo -> EndSession
    send_json(
        &mut write_half,
        json!({
            "id": 1,
            "method": "ProcessAuthStep",
            "params": {
                "username": "rpcuser",
                "ip_address": "127.0.0.1",
                "server_id": "pmmp-test",
                "step_type": "init"
            }
        }),
    )
    .await;
    let init_resp = read_json(&mut lines).await;
    assert_eq!(init_resp["id"], 1);
    let flow_token = init_resp["result"]["flow_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!flow_token.is_empty());

    send_json(
        &mut write_half,
        json!({
            "id": 2,
            "method": "ProcessAuthStep",
            "params": {
                "username": "rpcuser",
                "ip_address": "127.0.0.1",
                "server_id": "pmmp-test",
                "step_type": "register",
                "input_data": "pass1234",
                "flow_token": flow_token
            }
        }),
    )
    .await;
    let reg_resp = read_json(&mut lines).await;
    assert_eq!(reg_resp["id"], 2);
    assert_eq!(reg_resp["result"]["success"], true);
    let session_token = reg_resp["result"]["session_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!session_token.is_empty());

    send_json(
        &mut write_half,
        json!({
            "id": 3,
            "method": "ValidateSession",
            "params": {
                "session_token": session_token,
                "ip_address": "127.0.0.1"
            }
        }),
    )
    .await;
    let val_resp = read_json(&mut lines).await;
    assert_eq!(val_resp["id"], 3);
    assert_eq!(val_resp["result"]["is_valid"], true);
    assert_eq!(val_resp["result"]["username"], "rpcuser");

    send_json(
        &mut write_half,
        json!({
            "id": 4,
            "method": "GetPlayerInfo",
            "params": {
                "target_username": "rpcuser",
                "requestor_id": "test"
            }
        }),
    )
    .await;
    let info_resp = read_json(&mut lines).await;
    assert_eq!(info_resp["id"], 4);
    assert_eq!(info_resp["result"]["exists"], true);

    send_json(
        &mut write_half,
        json!({
            "id": 5,
            "method": "EndSession",
            "params": {
                "username": "rpcuser",
                "session_token": session_token
            }
        }),
    )
    .await;
    let end_resp = read_json(&mut lines).await;
    assert_eq!(end_resp["id"], 5);
    assert_eq!(end_resp["result"]["success"], true);

    // 3. Push FETCH_SCOPES and reply SCOPE_DATA_RESPONSE
    let (tx, rx) = oneshot::channel::<serde_json::Map<String, Value>>();
    core.pending_scope_requests.write().await.insert(
        "req-42".to_string(),
        PendingScopeRequest {
            requested_scopes: ["economy:balance"].into_iter().map(String::from).collect(),
            expected_servers: ["pmmp-test", "pmmp-other"]
                .into_iter()
                .map(String::from)
                .collect(),
            responded_servers: HashSet::new(),
            merged_data: serde_json::Map::new(),
            notify: Some(tx),
        },
    );
    let sender = core
        .clients
        .read()
        .await
        .get("pmmp-test")
        .unwrap()
        .sender
        .clone();
    sender
        .send(CoreCommand {
            r#type: CommandType::FetchScopes as i32,
            target_username: "rpcuser".to_string(),
            payload: json!({"request_id": "req-42", "scopes": ["economy:balance"]}).to_string(),
        })
        .await
        .unwrap();

    let cmd_msg = read_json(&mut lines).await;
    assert_eq!(cmd_msg["command"]["type"], CommandType::FetchScopes as i32);
    assert_eq!(cmd_msg["command"]["target_username"], "rpcuser");

    // Empty SCOPE_DATA_RESPONSE from one of two expected servers must keep waiting for the other server
    let empty_reply = json!({"request_id": "req-42", "data": {}}).to_string();
    send_json(
        &mut write_half,
        json!({
            "event": {
                "server_id": "pmmp-test",
                "type": EventType::ScopeDataResponse as i32,
                "username": "rpcuser",
                "payload": empty_reply
            }
        }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(core
        .pending_scope_requests
        .read()
        .await
        .contains_key("req-42"));

    let reply_payload =
        json!({"request_id": "req-42", "data": {"economy:balance": 250}}).to_string();
    send_json(
        &mut write_half,
        json!({
            "event": {
                "server_id": "pmmp-test",
                "type": EventType::ScopeDataResponse as i32,
                "username": "rpcuser",
                "payload": reply_payload
            }
        }),
    )
    .await;

    let scope_data = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(scope_data["economy:balance"], 250);

    // 4. SERVER_STOP unregisters channel
    send_json(
        &mut write_half,
        json!({
            "event": {
                "server_id": "pmmp-test",
                "type": EventType::ServerStop as i32
            }
        }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!core.clients.read().await.contains_key("pmmp-test"));

    server_task.abort();
}

async fn spawn_test_server(
    rpc_secret: Option<&str>,
) -> (
    std::net::SocketAddr,
    Arc<XAuthCoreService>,
    tokio::task::JoinHandle<()>,
) {
    let db = common::setup_test_db().await;
    let mut raw_settings = (*common::get_test_settings()).clone();
    raw_settings.network.rpc_secret = rpc_secret.map(String::from);
    raw_settings.auth_flow.register_chain = vec!["register".to_string()];
    let settings = Arc::new(raw_settings);
    let rsa_key = Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
        &settings.jwt.rsa_private_key_path,
    ));
    let core = Arc::new(XAuthCoreService::new(db, settings, rsa_key).await);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let core_for_server = (*core).clone();
    let server_task = tokio::spawn(async move {
        let _ = xauth_core::transport::rpc::serve(listener, core_for_server).await;
    });

    (addr, core, server_task)
}

#[tokio::test]
async fn rpc_secret_auth_and_hijack_protection() {
    let (addr, core, server_task) = spawn_test_server(Some("top-secret")).await;

    // Connection A authenticates via Authenticate RPC and registers server "lobby-1"
    let stream_a = TcpStream::connect(addr).await.unwrap();
    let (read_a, mut write_a) = stream_a.into_split();
    let mut lines_a = BufReader::new(read_a).lines();

    // Unauthenticated RPC must be rejected
    send_json(
        &mut write_a,
        json!({
            "id": 1,
            "method": "GetPlayerInfo",
            "params": { "target_username": "nobody", "requestor_id": "test" }
        }),
    )
    .await;
    let unauth_resp = read_json(&mut lines_a).await;
    assert_eq!(
        unauth_resp["error"]["code"],
        xauth_core::protocol::ServiceError::CODE_UNAUTHENTICATED
    );

    // Wrong secret must be rejected
    send_json(
        &mut write_a,
        json!({ "id": 2, "method": "Authenticate", "params": { "secret": "wrong" } }),
    )
    .await;
    let wrong_resp = read_json(&mut lines_a).await;
    assert_eq!(
        wrong_resp["error"]["code"],
        xauth_core::protocol::ServiceError::CODE_UNAUTHENTICATED
    );

    // Valid Authenticate RPC succeeds
    send_json(
        &mut write_a,
        json!({ "id": 3, "method": "Authenticate", "params": { "secret": "top-secret" } }),
    )
    .await;
    let ok_resp = read_json(&mut lines_a).await;
    assert_eq!(ok_resp["result"]["authenticated"], true);

    send_json(
        &mut write_a,
        json!({ "event": { "server_id": "lobby-1", "type": EventType::ServerStart as i32 } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(core.clients.read().await.contains_key("lobby-1"));

    // Connection B authenticates via SERVER_START payload secret and tries to stop "lobby-1"
    let stream_b = TcpStream::connect(addr).await.unwrap();
    let (_read_b, mut write_b) = stream_b.into_split();
    send_json(
        &mut write_b,
        json!({
            "event": {
                "server_id": "survival-1",
                "type": EventType::ServerStart as i32,
                "payload": json!({ "secret": "top-secret" }).to_string()
            }
        }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(core.clients.read().await.contains_key("survival-1"));

    // Hijack attempt must be ignored
    send_json(
        &mut write_b,
        json!({ "event": { "server_id": "lobby-1", "type": EventType::ServerStop as i32 } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(core.clients.read().await.contains_key("lobby-1"));

    server_task.abort();
}

#[tokio::test]
async fn rpc_reconnect_does_not_drop_new_connection() {
    let (addr, core, server_task) = spawn_test_server(None).await;

    let stream_old = TcpStream::connect(addr).await.unwrap();
    let (_read_old, mut write_old) = stream_old.into_split();
    send_json(
        &mut write_old,
        json!({ "event": { "server_id": "lobby-1", "type": EventType::ServerStart as i32 } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let old_conn_id = core.clients.read().await.get("lobby-1").unwrap().conn_id;

    let stream_new = TcpStream::connect(addr).await.unwrap();
    let (_read_new, mut write_new) = stream_new.into_split();
    send_json(
        &mut write_new,
        json!({ "event": { "server_id": "lobby-1", "type": EventType::ServerStart as i32 } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let new_conn_id = core.clients.read().await.get("lobby-1").unwrap().conn_id;
    assert_ne!(old_conn_id, new_conn_id);

    // Dropping old socket must leave new socket registered
    drop(write_old);
    drop(_read_old);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let current = core.clients.read().await.get("lobby-1").cloned();
    assert!(current.is_some());
    assert_eq!(current.unwrap().conn_id, new_conn_id);

    server_task.abort();
}

#[tokio::test]
async fn rpc_multi_server_scope_aggregation_and_empty_fast_completion() {
    let (addr, core, server_task) = spawn_test_server(None).await;

    let stream_a = TcpStream::connect(addr).await.unwrap();
    let (_read_a, mut write_a) = stream_a.into_split();
    send_json(
        &mut write_a,
        json!({ "event": { "server_id": "lobby-1", "type": EventType::ServerStart as i32 } }),
    )
    .await;

    let stream_b = TcpStream::connect(addr).await.unwrap();
    let (_read_b, mut write_b) = stream_b.into_split();
    send_json(
        &mut write_b,
        json!({ "event": { "server_id": "survival-1", "type": EventType::ServerStart as i32 } }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 1. Merge distinct scopes from two servers
    let (tx, rx) = oneshot::channel::<serde_json::Map<String, Value>>();
    core.pending_scope_requests.write().await.insert(
        "req-merge".to_string(),
        PendingScopeRequest {
            requested_scopes: ["ranks", "economy"].into_iter().map(String::from).collect(),
            expected_servers: ["lobby-1", "survival-1"]
                .into_iter()
                .map(String::from)
                .collect(),
            responded_servers: HashSet::new(),
            merged_data: serde_json::Map::new(),
            notify: Some(tx),
        },
    );

    send_json(
        &mut write_a,
        json!({
            "event": {
                "server_id": "lobby-1",
                "type": EventType::ScopeDataResponse as i32,
                "username": "alice",
                "payload": json!({"request_id": "req-merge", "data": {"ranks": "Owner"}}).to_string()
            }
        }),
    )
    .await;
    send_json(
        &mut write_b,
        json!({
            "event": {
                "server_id": "survival-1",
                "type": EventType::ScopeDataResponse as i32,
                "username": "alice",
                "payload": json!({"request_id": "req-merge", "data": {"economy": 500}}).to_string()
            }
        }),
    )
    .await;

    let merged = tokio::time::timeout(std::time::Duration::from_millis(500), rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(merged["ranks"], "Owner");
    assert_eq!(merged["economy"], 500);

    // 2. All servers replying {} completes immediately without waiting for timeout
    let (tx_empty, rx_empty) = oneshot::channel::<serde_json::Map<String, Value>>();
    core.pending_scope_requests.write().await.insert(
        "req-empty".to_string(),
        PendingScopeRequest {
            requested_scopes: ["unknown"].into_iter().map(String::from).collect(),
            expected_servers: ["lobby-1", "survival-1"]
                .into_iter()
                .map(String::from)
                .collect(),
            responded_servers: HashSet::new(),
            merged_data: serde_json::Map::new(),
            notify: Some(tx_empty),
        },
    );

    send_json(
        &mut write_a,
        json!({
            "event": {
                "server_id": "lobby-1",
                "type": EventType::ScopeDataResponse as i32,
                "username": "alice",
                "payload": json!({"request_id": "req-empty", "data": {}}).to_string()
            }
        }),
    )
    .await;
    send_json(
        &mut write_b,
        json!({
            "event": {
                "server_id": "survival-1",
                "type": EventType::ScopeDataResponse as i32,
                "username": "alice",
                "payload": json!({"request_id": "req-empty", "data": {}}).to_string()
            }
        }),
    )
    .await;

    let empty = tokio::time::timeout(std::time::Duration::from_millis(500), rx_empty)
        .await
        .unwrap()
        .unwrap();
    assert!(empty.is_empty());

    server_task.abort();
}

#[tokio::test]
async fn rpc_closes_connection_on_oversized_line() {
    let (addr, _core, server_task) = spawn_test_server(None).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut lines = BufReader::new(read_half).lines();

    let oversized = vec![b'a'; (256 * 1024) + 128];
    let _ = write_half.write_all(&oversized).await;
    let _ = write_half.write_all(b"\n").await;
    let _ = write_half.flush().await;

    let next = tokio::time::timeout(std::time::Duration::from_secs(2), lines.next_line())
        .await
        .unwrap();
    assert!(matches!(next, Ok(None) | Err(_)));

    server_task.abort();
}

#[tokio::test]
async fn proxy_session_round_trip_across_two_backends() {
    let (addr, _, task) = spawn_test_server(Some("proxy-test")).await;
    let (a, mut lobby) = TcpStream::connect(addr).await.unwrap().into_split();
    let (b, mut survival) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut a = BufReader::new(a).lines();
    let mut b = BufReader::new(b).lines();
    let auth = json!({"id":1,"method":"Authenticate","params":{"secret":"proxy-test"}});
    send_json(&mut lobby, auth.clone()).await;
    assert_eq!(read_json(&mut a).await["result"]["authenticated"], true);
    let mut login = json!({"id":2,"method":"ProcessAuthStep","params":{
        "username":"Alex","ip_address":"192.0.2.10","server_id":"lobby-1","step_type":"init"
    }});
    send_json(&mut lobby, login.clone()).await;
    let init = read_json(&mut a).await;
    login["params"]["flow_token"] = init["result"]["flow_token"].clone();
    login["params"]["step_type"] = json!("register");
    login["params"]["input_data"] = json!("pass1234");
    send_json(&mut lobby, login).await;
    let token = read_json(&mut a).await["result"]["session_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let params =
        json!({"username":"Alex","ip_address":"192.0.2.10","connection_id":"a".repeat(64)});
    let mut bind = json!({"id":3,"method":"BindProxySession","params":params});
    bind["params"]["session_token"] = json!(token);
    send_json(&mut lobby, bind).await;
    let bound = read_json(&mut a).await;
    assert_eq!(bound["result"]["is_valid"], true);

    let resume = json!({"id":4,"method":"ResumeProxySession","params":params});
    send_json(&mut survival, resume.clone()).await;
    assert_eq!(read_json(&mut b).await["error"]["code"], 16);
    send_json(&mut survival, auth).await;
    assert_eq!(read_json(&mut b).await["result"]["authenticated"], true);
    send_json(&mut survival, resume.clone()).await;
    let resumed = read_json(&mut b).await;
    assert_eq!(resumed["result"], bound["result"]);
    assert!(resumed["result"].get("session_token").is_none());

    send_json(
        &mut survival,
        json!({"id":5,"method":"EndSession","params":params}),
    )
    .await;
    assert_eq!(read_json(&mut b).await["result"]["success"], true);
    send_json(&mut lobby, resume).await;
    assert_eq!(read_json(&mut a).await["result"]["is_valid"], false);
    send_json(
        &mut lobby,
        json!({"id":6,"method":"ValidateSession","params":{
        "session_token":token,"ip_address":"192.0.2.10"}}),
    )
    .await;
    assert_eq!(read_json(&mut a).await["result"]["is_valid"], false);
    task.abort();
}

#[tokio::test]
async fn proxy_session_requires_configured_secret() {
    let (addr, _, task) = spawn_test_server(None).await;
    let (read, mut write) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut lines = BufReader::new(read).lines();
    for method in ["BindProxySession", "ResumeProxySession", "EndSession"] {
        send_json(
            &mut write,
            json!({"id":1,"method":method,"params":{"connection_id":"b".repeat(64)}}),
        )
        .await;
        assert_eq!(read_json(&mut lines).await["error"]["code"], 16);
    }
    task.abort();
}
