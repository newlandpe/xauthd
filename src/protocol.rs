use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, RwLock};

pub type ClientSender = mpsc::Sender<CoreCommand>;

#[derive(Debug, Clone)]
pub struct ClientEntry {
    pub conn_id: u64,
    pub sender: ClientSender,
}

pub type ClientMap = Arc<RwLock<HashMap<String, ClientEntry>>>;

#[derive(Debug)]
pub struct PendingScopeRequest {
    pub requested_scopes: HashSet<String>,
    pub expected_servers: HashSet<String>,
    pub responded_servers: HashSet<String>,
    pub merged_data: serde_json::Map<String, serde_json::Value>,
    pub notify: Option<oneshot::Sender<serde_json::Map<String, serde_json::Value>>>,
}

pub type PendingScopeMap = Arc<RwLock<HashMap<String, PendingScopeRequest>>>;

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= (ab ^ bb) as usize;
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError {
    pub code: i32,
    pub message: String,
}

impl ServiceError {
    pub const CODE_INVALID_ARGUMENT: i32 = 3;
    pub const CODE_UNIMPLEMENTED: i32 = 12;
    pub const CODE_INTERNAL: i32 = 13;
    pub const CODE_UNAUTHENTICATED: i32 = 16;

    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self {
            code: Self::CODE_UNAUTHENTICATED,
            message: msg.into(),
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            code: Self::CODE_INTERNAL,
            message: msg.into(),
        }
    }
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthErrorCode {
    #[default]
    AuthErrorNone = 0,
    AuthErrorInvalidPassword = 1,
    AuthErrorUserAlreadyExists = 2,
    AuthErrorInvalidTotp = 3,
    AuthErrorAccountLocked = 4,
    AuthErrorRateLimitedIp = 5,
    AuthErrorRateLimitedUsername = 6,
    AuthErrorInvalidStep = 7,
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    ServerStart = 0,
    ServerStop = 1,
    PlayerJoin = 2,
    PlayerQuit = 3,
    StateUpdate = 4,
    ScopeDataResponse = 5,
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandType {
    KickPlayer = 0,
    SendMessage = 1,
    ForceStateSync = 2,
    RequireReauth = 3,
    FetchScopes = 4,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthStepRequest {
    pub username: String,
    pub ip_address: String,
    pub server_id: String,
    pub step_type: String,
    pub input_data: String,
    pub flow_token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthStepResponse {
    pub success: bool,
    pub message: String,
    pub next_action: String,
    pub session_token: String,
    pub flow_token: String,
    pub action_payload: String,
    pub error_code: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySessionRequest {
    pub username: String,
    pub connection_id: String,
    pub ip_address: String,
}

impl ProxySessionRequest {
    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.connection_id.len() != 64
            || !self
                .connection_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.username.trim().is_empty()
            || self.ip_address.parse::<std::net::IpAddr>().is_err()
        {
            return Err(ServiceError {
                code: ServiceError::CODE_INVALID_ARGUMENT,
                message: "Invalid proxy connection, username or IP address".into(),
            });
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct BindProxySessionRequest {
    #[serde(flatten)]
    pub connection: ProxySessionRequest,
    pub session_token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionRequest {
    pub session_token: String,
    pub ip_address: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionResponse {
    pub is_valid: bool,
    pub username: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EndSessionRequest {
    pub username: String,
    pub session_token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EndSessionResponse {
    pub success: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginEvent {
    pub server_id: String,
    #[serde(rename = "type")]
    pub r#type: i32,
    pub username: String,
    pub ip_address: String,
    pub payload: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreCommand {
    #[serde(rename = "type")]
    pub r#type: i32,
    pub target_username: String,
    pub payload: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthTokenRequest {
    pub client_id: String,
    pub client_secret: String,
    pub code: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthTokenResponse {
    pub success: bool,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i32,
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthRevokeRequest {
    pub token: String,
    pub client_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthRevokeResponse {
    pub success: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PlayerInfoRequest {
    pub target_username: String,
    pub requestor_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PlayerInfoResponse {
    pub exists: bool,
    pub username: String,
    pub is_banned: bool,
    pub has_2fa: bool,
    pub last_ip: String,
    pub last_login: i64,
    pub failed_attempts: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ForcePasswordChangeRequest {
    pub target_username: String,
    pub immediate_kick: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ForcePasswordChangeResponse {
    pub success: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ManageAccountRequest {
    pub action: String,
    pub session_token: String,
    pub ip_address: String,
    pub session_id: i64,
    pub current_password: String,
    pub new_password: String,
    pub totp_code: String,
    pub totp_secret: String,
    pub end_other_sessions: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ManageAccountResponse {
    pub success: bool,
    pub code: String,
    pub username: String,
    pub has_2fa: bool,
    pub totp_secret: String,
    pub otpauth_uri: String,
    pub sessions_ended: u64,
    pub sessions: Vec<AccountSessionInfo>,
    pub revoked_session_token_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountSessionInfo {
    pub id: i64,
    pub ip_address: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub is_current: bool,
}
