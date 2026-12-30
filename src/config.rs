use config::{Config, ConfigError, File};
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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
        let executable = std::env::current_exe().ok();
        let config_path = find_config_path()?;
        if !config_path.is_file() {
            if let Some(legacy_config_path) = find_legacy_config_path(executable.as_deref()) {
                tracing::info!(
                    "Migrating configuration from '{}' to '{}'",
                    legacy_config_path.display(),
                    config_path.display()
                );
                migrate_config(&legacy_config_path, &config_path)?;
            } else {
                tracing::info!(
                    "Configuration file '{}' not found, creating the default configuration...",
                    config_path.display()
                );
                create_default_config(&config_path)?;
            }
        }

        let s = Config::builder()
            .add_source(File::from(config_path.clone()).required(true))
            .build()?;

        let mut settings: Self = s.try_deserialize()?;
        let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        settings.database.url =
            resolve_sqlite_url(config_dir, &settings.database.url, executable.as_deref());
        settings.jwt.rsa_private_key_path = resolve_file_path(
            config_dir,
            &settings.jwt.rsa_private_key_path,
            executable.as_deref(),
        );
        settings.web.templates_dir = resolve_directory_path(
            config_dir,
            &settings.web.templates_dir,
            executable.as_deref(),
        );
        if let Some(public_dir) = &mut settings.web.public_dir {
            if !public_dir.is_empty() {
                *public_dir = resolve_directory_path(config_dir, public_dir, executable.as_deref());
            }
        }

        Ok(settings)
    }
}

fn find_config_path() -> Result<PathBuf, ConfigError> {
    config_path_from_environment(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
    .ok_or_else(|| {
        ConfigError::Message(
            "cannot determine the xauthd configuration directory; set XDG_CONFIG_HOME to an absolute path or set HOME".into(),
        )
    })
}

fn config_path_from_environment(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    let config_home = xdg_config_home
        .filter(|path| path.is_absolute())
        .or_else(|| {
            home.filter(|path| path.is_absolute())
                .map(|path| path.join(".config"))
        })?;

    Some(config_home.join("xauthd").join("xauthd.toml"))
}

fn find_legacy_config_path(executable: Option<&Path>) -> Option<PathBuf> {
    let executable_dir = executable?.parent()?;
    executable_dir
        .ancestors()
        .map(|directory| directory.join("xauthd.toml"))
        .find(|path| path.is_file())
}

fn create_default_config(config_path: &Path) -> Result<(), ConfigError> {
    create_config_file(config_path, DEFAULT_CONFIG.as_bytes())
}

fn migrate_config(source_path: &Path, destination_path: &Path) -> Result<(), ConfigError> {
    let config_contents = fs::read(source_path).map_err(|error| {
        ConfigError::Message(format!(
            "failed to read legacy configuration '{}': {error}",
            source_path.display()
        ))
    })?;
    create_config_file(destination_path, &config_contents)
}

fn create_config_file(config_path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    let parent = config_path.parent().ok_or_else(|| {
        ConfigError::Message(format!(
            "cannot determine the parent directory for '{}'",
            config_path.display()
        ))
    })?;
    create_config_directory(parent).map_err(|error| {
        ConfigError::Message(format!(
            "failed to create configuration directory '{}': {error}",
            parent.display()
        ))
    })?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = match options.open(config_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(error) => {
            return Err(ConfigError::Message(format!(
                "failed to create configuration file '{}': {error}",
                config_path.display()
            )))
        }
    };

    if let Err(error) = file.write_all(contents) {
        let _ = fs::remove_file(config_path);
        return Err(ConfigError::Message(format!(
            "failed to write default configuration to '{}': {error}",
            config_path.display()
        )));
    }

    Ok(())
}

fn create_config_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn resolve_file_path(config_dir: &Path, value: &str, executable: Option<&Path>) -> String {
    let path = Path::new(value);
    if path.is_absolute() || value.is_empty() {
        return value.to_owned();
    }

    find_existing_relative_path(config_dir, path, executable, Path::is_file)
        .unwrap_or_else(|| normalize_path(&config_dir.join(path)))
        .to_string_lossy()
        .into_owned()
}

fn resolve_directory_path(config_dir: &Path, value: &str, executable: Option<&Path>) -> String {
    let path = Path::new(value);
    if path.is_absolute() || value.is_empty() {
        return value.to_owned();
    }

    find_existing_relative_path(config_dir, path, executable, Path::is_dir)
        .unwrap_or_else(|| normalize_path(&config_dir.join(path)))
        .to_string_lossy()
        .into_owned()
}

fn find_existing_relative_path(
    config_dir: &Path,
    path: &Path,
    executable: Option<&Path>,
    is_valid: fn(&Path) -> bool,
) -> Option<PathBuf> {
    let config_relative_path = config_dir.join(path);
    if is_valid(&config_relative_path) {
        return Some(normalize_path(&config_relative_path));
    }

    let executable_dir = executable?.parent()?;
    executable_dir
        .ancestors()
        .map(|directory| directory.join(path))
        .find(|candidate| is_valid(candidate))
        .map(|candidate| normalize_path(&candidate))
}

fn normalize_path(path: &Path) -> PathBuf {
    path.components().collect()
}

fn resolve_sqlite_url(config_dir: &Path, url: &str, executable: Option<&Path>) -> String {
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

    let absolute_path = find_existing_relative_path(config_dir, path, executable, Path::is_file)
        .unwrap_or_else(|| normalize_path(&config_dir.join(path)));
    match query {
        Some(query) => format!("sqlite://{}?{}", absolute_path.display(), query),
        None => format!("sqlite://{}", absolute_path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "xauthd-config-tests-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn uses_absolute_xdg_config_home() {
        let path = config_path_from_environment(
            Some(PathBuf::from("/tmp/xauthd-xdg")),
            Some(PathBuf::from("/home/tester")),
        );

        assert_eq!(
            path,
            Some(PathBuf::from("/tmp/xauthd-xdg/xauthd/xauthd.toml"))
        );
    }

    #[test]
    fn falls_back_to_home_config_when_xdg_path_is_missing_or_relative() {
        for xdg_config_home in [None, Some(PathBuf::from("relative/config"))] {
            let path =
                config_path_from_environment(xdg_config_home, Some(PathBuf::from("/home/tester")));

            assert_eq!(
                path,
                Some(PathBuf::from("/home/tester/.config/xauthd/xauthd.toml"))
            );
        }
    }

    #[test]
    fn reports_no_config_path_without_absolute_xdg_or_home() {
        assert_eq!(config_path_from_environment(None, None), None);
        assert_eq!(
            config_path_from_environment(
                Some(PathBuf::from("relative/config")),
                Some(PathBuf::from("relative/home"))
            ),
            None
        );
    }

    #[test]
    fn creates_default_config_and_parent_directories() {
        let temp = TestDirectory::new();
        let config_path = temp.path().join("xdg/xauthd/xauthd.toml");

        create_default_config(&config_path).unwrap();

        assert_eq!(fs::read_to_string(config_path).unwrap(), DEFAULT_CONFIG);
    }

    #[test]
    fn migrates_legacy_config_from_application_directory() {
        let temp = TestDirectory::new();
        let application_dir = temp.path().join("application");
        let executable = application_dir.join("target/release/xauth-core");
        let legacy_config = application_dir.join("xauthd.toml");
        let destination = temp.path().join("home/.config/xauthd/xauthd.toml");
        fs::create_dir_all(&application_dir).unwrap();
        fs::write(&legacy_config, "[network]\nrpc_secret = \"custom\"\n").unwrap();

        assert_eq!(
            find_legacy_config_path(Some(&executable)),
            Some(legacy_config.clone())
        );

        migrate_config(&legacy_config, &destination).unwrap();

        assert_eq!(
            fs::read_to_string(destination).unwrap(),
            "[network]\nrpc_secret = \"custom\"\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn creates_default_config_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TestDirectory::new();
        let config_path = temp.path().join("xdg/xauthd/xauthd.toml");
        create_default_config(&config_path).unwrap();

        assert_eq!(
            fs::metadata(&config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(config_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn resolves_relative_file_paths_from_config_directory() {
        let config_dir = Path::new("/home/tester/.config/xauthd");

        assert_eq!(
            resolve_file_path(config_dir, "private_key.pem", None),
            "/home/tester/.config/xauthd/private_key.pem"
        );
        assert_eq!(
            resolve_file_path(config_dir, "/etc/xauthd/private_key.pem", None),
            "/etc/xauthd/private_key.pem"
        );
    }

    #[test]
    fn resolves_relative_sqlite_path_and_keeps_query_parameters() {
        assert_eq!(
            resolve_sqlite_url(
                Path::new("/home/tester/.config/xauthd"),
                "sqlite://data.sqlite?mode=rwc",
                None
            ),
            "sqlite:///home/tester/.config/xauthd/data.sqlite?mode=rwc"
        );
    }

    #[test]
    fn leaves_absolute_and_non_sqlite_database_urls_unchanged() {
        for url in [
            "sqlite:///var/lib/xauthd/data.sqlite?mode=rwc",
            "sqlite::memory:",
            "postgres://localhost/xauthd",
        ] {
            assert_eq!(resolve_sqlite_url(Path::new("/tmp/config"), url, None), url);
        }
    }

    #[test]
    fn reuses_existing_database_next_to_application_after_migration() {
        let temp = TestDirectory::new();
        let config_dir = temp.path().join("home/.config/xauthd");
        let application_dir = temp.path().join("application");
        let executable = application_dir.join("target/release/xauth-core");
        let database_path = application_dir.join("data.sqlite");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&application_dir).unwrap();
        fs::write(&database_path, b"existing database").unwrap();

        assert_eq!(
            resolve_sqlite_url(
                &config_dir,
                "sqlite://data.sqlite?mode=rwc",
                Some(&executable)
            ),
            format!("sqlite://{}?mode=rwc", database_path.display())
        );
    }

    #[test]
    fn resolves_templates_from_application_when_config_directory_has_no_templates() {
        let temp = TestDirectory::new();
        let config_dir = temp.path().join("config/xauthd");
        let application_dir = temp.path().join("application");
        let executable = application_dir.join("target/release/xauth-core");
        let templates_dir = application_dir.join("templates");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&templates_dir).unwrap();

        assert_eq!(
            resolve_directory_path(&config_dir, "./templates", Some(&executable)),
            templates_dir.to_string_lossy()
        );
    }

    #[test]
    fn prefers_templates_next_to_config_when_available() {
        let temp = TestDirectory::new();
        let config_dir = temp.path().join("config/xauthd");
        let templates_dir = config_dir.join("templates");
        let application_dir = temp.path().join("application");
        let executable = application_dir.join("target/release/xauth-core");
        fs::create_dir_all(&templates_dir).unwrap();
        fs::create_dir_all(application_dir.join("templates")).unwrap();

        assert_eq!(
            resolve_directory_path(&config_dir, "./templates", Some(&executable)),
            templates_dir.to_string_lossy()
        );
    }
}
