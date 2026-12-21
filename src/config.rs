use config::{Config, ConfigError, File};
use serde::Deserialize;
use std::path::Path;

const DEFAULT_CONFIG: &str = include_str!("../xauthd.example.toml");

#[derive(Debug, Deserialize, Clone)]
pub struct DatabaseSettings {
    pub url: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RedisSettings {
    pub enabled: bool,
    pub url: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct NetworkSettings {
    #[serde(default = "default_rpc_address")]
    pub rpc_address: String,
    pub web_address: String,
    #[serde(default)]
    pub rpc_secret: Option<String>,
}

impl NetworkSettings {
    pub fn effective_rpc_secret(&self) -> Option<&str> {
        self.rpc_secret
            .as_deref()
            .filter(|secret| !secret.is_empty())
    }
}

fn default_rpc_address() -> String {
    "127.0.0.1:50052".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct BcryptSettings {
    pub cost: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Argon2idSettings {
    pub memory_cost: u32,
    pub time_cost: u32,
    pub threads: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct PasswordHashingOptions {
    #[serde(rename = "BCRYPT")]
    pub bcrypt: Option<BcryptSettings>,
    #[serde(rename = "ARGON2ID")]
    pub argon2id: Option<Argon2idSettings>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct PasswordHashingSettings {
    pub algorithm: String,
    pub options: Option<PasswordHashingOptions>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JwtSettings {
    pub secret: String,
    pub rsa_private_key_path: String,
    pub session_ttl: usize,
    pub auth_code_ttl: usize,
    pub access_token_ttl: usize,
    pub refresh_token_ttl: usize,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SessionIpCheckMode {
    #[default]
    Strict,
    Subnet,
    Off,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SecuritySettings {
    pub max_failed_attempts: i32,
    pub failed_attempts_reset_interval: i64,
    #[serde(default)]
    pub session_ip_check: SessionIpCheckMode,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AuthFlowSettings {
    pub register_chain: Vec<String>,
    pub login_chain: Vec<String>,
    pub max_attempts_per_step: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WebSettings {
    pub templates_dir: String,
    pub public_dir: Option<String>,
    #[serde(default = "default_issuer_url")]
    pub issuer_url: String,
}

fn default_issuer_url() -> String {
    "http://localhost:8080".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct TotpSettings {
    pub required: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub max_attempts_per_ip: u32,
    pub max_attempts_per_username: u32,
    pub window_seconds: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Settings {
    pub database: DatabaseSettings,
    pub redis: RedisSettings,
    pub network: NetworkSettings,
    pub password_hashing: PasswordHashingSettings,
    pub jwt: JwtSettings,
    pub security: SecuritySettings,
    pub auth_flow: AuthFlowSettings,
    pub totp: TotpSettings,
    pub web: WebSettings,
    pub rate_limit: RateLimitSettings,
}

impl Settings {
    pub fn new() -> Result<Self, ConfigError> {
        if !Path::new("xauthd.toml").exists() {
            tracing::info!("xauthd.toml not found, generating default configuration...");
            if let Err(e) = std::fs::write("xauthd.toml", DEFAULT_CONFIG) {
                tracing::warn!("Failed to create default xauthd.toml: {}", e);
            }
        }

        let s = Config::builder()
            .add_source(File::with_name("xauthd").required(true))
            .build()?;

        s.try_deserialize()
    }
}
