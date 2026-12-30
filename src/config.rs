use config::{Config, ConfigError, File};
use serde::Deserialize;
use std::path::{Path, PathBuf};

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
        let config_path = find_config_path();
        if !config_path.is_file() {
            tracing::info!("xauthd.toml not found, generating default configuration...");
            if let Err(e) = std::fs::write(&config_path, DEFAULT_CONFIG) {
                tracing::warn!("Failed to create default xauthd.toml: {}", e);
            }
        }

        let s = Config::builder()
            .add_source(File::from(config_path.clone()).required(true))
            .build()?;

        let mut settings: Self = s.try_deserialize()?;
        let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        settings.database.url = resolve_sqlite_url(config_dir, &settings.database.url);
        settings.jwt.rsa_private_key_path =
            resolve_file_path(config_dir, &settings.jwt.rsa_private_key_path);
        settings.web.templates_dir = resolve_file_path(config_dir, &settings.web.templates_dir);
        if let Some(public_dir) = &mut settings.web.public_dir {
            if !public_dir.is_empty() {
                *public_dir = resolve_file_path(config_dir, public_dir);
            }
        }

        Ok(settings)
    }
}

fn find_config_path() -> PathBuf {
    let working_directory_config = std::env::current_dir()
        .ok()
        .map(|directory| directory.join("xauthd.toml"));
    if let Some(path) = working_directory_config
        .as_ref()
        .filter(|path| path.is_file())
    {
        return path.clone();
    }

    if let Ok(executable) = std::env::current_exe() {
        if let Some(executable_dir) = executable.parent() {
            for directory in executable_dir.ancestors() {
                let path = directory.join("xauthd.toml");
                if path.is_file() {
                    return path;
                }
            }
        }
    }

    working_directory_config.unwrap_or_else(|| PathBuf::from("xauthd.toml"))
}

fn resolve_file_path(config_dir: &Path, value: &str) -> String {
    let path = Path::new(value);
    if path.is_absolute() || value.is_empty() {
        return value.to_owned();
    }

    config_dir.join(path).to_string_lossy().into_owned()
}

fn resolve_sqlite_url(config_dir: &Path, url: &str) -> String {
    let Some(database_and_query) = url.strip_prefix("sqlite://") else {
        return url.to_owned();
    };
    let (database_path, query) = database_and_query
        .split_once('?')
        .map_or((database_and_query, None), |(path, query)| {
            (path, Some(query))
        });
    let path = Path::new(database_path);
    if path.is_absolute() || database_path.is_empty() || database_path == ":memory:" {
        return url.to_owned();
    }

    let absolute_path = config_dir.join(path);
    match query {
        Some(query) => format!("sqlite://{}?{}", absolute_path.display(), query),
        None => format!("sqlite://{}", absolute_path.display()),
    }
}
