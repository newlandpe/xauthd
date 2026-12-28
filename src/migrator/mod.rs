use sea_orm_migration::prelude::*;

mod m20260727_000001_create_user_table;
mod m20260727_000002_create_token_blacklist;
mod m20260727_000003_create_oauth_clients;
mod m20260727_000004_create_sessions_table;
mod m20260727_000005_create_oauth_tokens_table;
mod m20260729_000006_add_totp_secret;
mod m20261221_000007_add_oauth_client_name;
mod m20261228_000008_add_proxy_connection;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20260727_000001_create_user_table::Migration),
            Box::new(m20260727_000002_create_token_blacklist::Migration),
            Box::new(m20260727_000003_create_oauth_clients::Migration),
            Box::new(m20260727_000004_create_sessions_table::Migration),
            Box::new(m20260727_000005_create_oauth_tokens_table::Migration),
            Box::new(m20260729_000006_add_totp_secret::Migration),
            Box::new(m20261221_000007_add_oauth_client_name::Migration),
            Box::new(m20261228_000008_add_proxy_connection::Migration),
        ]
    }
}
