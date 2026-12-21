#![allow(dead_code)]

use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Schema};
use std::sync::Arc;
use xauth_core::config::{
    AuthFlowSettings, DatabaseSettings, JwtSettings, NetworkSettings, PasswordHashingSettings,
    SecuritySettings, SessionIpCheckMode, Settings, TotpSettings, WebSettings,
};

pub async fn setup_test_db() -> DatabaseConnection {
    let path = format!("/tmp/xauthd_test_{}.sqlite", uuid::Uuid::new_v4());
    let db_uri = format!("sqlite://{}?mode=rwc", path);
    let db = Database::connect(&db_uri).await.unwrap();
    let builder = db.get_database_backend();
    let schema = Schema::new(builder);
    use xauth_core::db::entities::users::Entity as UserEntity;

    let stmts = vec![
        schema.create_table_from_entity(UserEntity),
        schema.create_table_from_entity(xauth_core::db::entities::sessions::Entity),
        schema.create_table_from_entity(xauth_core::db::entities::token_blacklist::Entity),
        schema.create_table_from_entity(xauth_core::db::entities::oauth_clients::Entity),
        schema.create_table_from_entity(xauth_core::db::entities::oauth_tokens::Entity),
    ];

    for stmt in stmts {
        db.execute(&stmt).await.unwrap();
    }

    db
}

pub fn get_test_settings() -> Arc<Settings> {
    Arc::new(Settings {
        database: DatabaseSettings {
            url: "sqlite::memory:".to_string(),
        },
        redis: xauth_core::config::RedisSettings {
            enabled: false,
            url: "redis://127.0.0.1:6379".to_string(),
        },
        network: NetworkSettings {
            rpc_address: "".into(),
            web_address: "".into(),
            rpc_secret: None,
        },
        password_hashing: PasswordHashingSettings {
            algorithm: "BCRYPT".into(),
            options: None,
        },
        jwt: JwtSettings {
            secret: "test_secret".into(),
            rsa_private_key_path: format!(
                "/tmp/xauthd_test_rsa_{}_{}.pem",
                std::process::id(),
                uuid::Uuid::new_v4()
            ),
            session_ttl: 3600,
            auth_code_ttl: 3600,
            access_token_ttl: 3600,
            refresh_token_ttl: 3600,
        },
        security: SecuritySettings {
            max_failed_attempts: 5,
            failed_attempts_reset_interval: 3600,
            session_ip_check: SessionIpCheckMode::Strict,
        },
        auth_flow: AuthFlowSettings {
            register_chain: vec!["password".into()],
            login_chain: vec!["password".into()],
            max_attempts_per_step: 3,
        },
        web: WebSettings {
            templates_dir: "templates".into(),
            public_dir: None,
            issuer_url: "http://localhost:8080".into(),
        },
        totp: TotpSettings { required: false },
        rate_limit: xauth_core::config::RateLimitSettings {
            enabled: true,
            max_attempts_per_ip: 10,
            max_attempts_per_username: 5,
            window_seconds: 60,
        },
    })
}
