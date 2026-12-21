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
