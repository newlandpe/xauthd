use crate::protocol::{ClientMap, PendingScopeMap};
use sea_orm::DatabaseConnection;
use std::sync::Arc;

pub struct AppStateInner {
    pub db: DatabaseConnection,
    pub settings: Arc<crate::config::Settings>,
    pub rsa_key: rsa::RsaPrivateKey,
    pub templates_dir: String,
    pub rpc_clients: ClientMap,
    pub pending_scope_requests: PendingScopeMap,
    pub rate_limiter: crate::services::rate_limit::RateLimiter,
}

pub type AppState = Arc<AppStateInner>;
