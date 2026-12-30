use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use clap::Subcommand;
use rand::Rng;
use sea_orm::DatabaseConnection;

use crate::config::PasswordHashingSettings;

#[derive(Subcommand)]
pub enum AdminCommands {
    /// Resets a player's password
    ResetPassword {
        username: String,
        new_password: String,
    },
    /// Unbans a player
    Unban { username: String },
    /// Creates a new OAuth2 Client
    CreateOauthClient {
        #[arg(long)]
        name: String,
        #[arg(long)]
        redirect_uri: String,
    },
}

pub struct CreatedOAuthClient {
    pub client_id: String,
    pub client_secret: String,
}

pub async fn reset_user_password(
    db: &DatabaseConnection,
    hashing: &PasswordHashingSettings,
    username: &str,
    new_password: &str,
) -> Result<bool, String> {
    let repo = crate::db::UserRepository::new(db.clone());
    let Some(user) = repo
        .get_user_by_name(username)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    let hash = crate::services::hash::hash_password(new_password, hashing)?;
    repo.update_password(user.id, &hash)
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

pub async fn set_user_banned(
    db: &DatabaseConnection,
    username: &str,
    banned: bool,
) -> Result<bool, String> {
    let repo = crate::db::UserRepository::new(db.clone());
    let Some(user) = repo
        .get_user_by_name(username)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    repo.set_banned(user.id, banned)
        .await
        .map_err(|e| e.to_string())?;
    if !banned {
        repo.reset_failed_attempts(user.id)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(true)
}

pub async fn create_oauth_client(
    db: &DatabaseConnection,
    name: &str,
    redirect_uri: &str,
) -> Result<CreatedOAuthClient, String> {
    let mut id_bytes = [0u8; 16];
    let mut secret_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut id_bytes);
    rand::rng().fill_bytes(&mut secret_bytes);

    let client_id = URL_SAFE_NO_PAD.encode(id_bytes);
    let client_secret = URL_SAFE_NO_PAD.encode(secret_bytes);

    let repo = crate::db::UserRepository::new(db.clone());
    repo.create_oauth_client(name, &client_id, &client_secret, redirect_uri)
        .await
        .map_err(|e| e.to_string())?;

    Ok(CreatedOAuthClient {
        client_id,
        client_secret,
    })
}

pub async fn run(
    admin_cmd: &AdminCommands,
    db: DatabaseConnection,
) -> Result<(), Box<dyn std::error::Error>> {
    let settings = crate::config::Settings::new()?;

    match admin_cmd {
        AdminCommands::ResetPassword {
            username,
            new_password,
        } => {
            if reset_user_password(&db, &settings.password_hashing, username, new_password)
                .await
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?
            {
                tracing::info!("Password reset successfully for user '{}'.", username);
            } else {
                tracing::error!("User '{}' not found.", username);
            }
        }
        AdminCommands::Unban { username } => {
            if set_user_banned(&db, username, false)
                .await
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?
            {
                tracing::info!("User '{}' has been unbanned.", username);
            } else {
                tracing::error!("User '{}' not found.", username);
            }
        }
        AdminCommands::CreateOauthClient { name, redirect_uri } => {
            let client = create_oauth_client(&db, name, redirect_uri)
                .await
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

            println!("OAuth2 Client '{}' created successfully!", name);
            println!("Client ID: {}", client.client_id);
            println!("Client Secret: {}", client.client_secret);
            println!("Redirect URI: {}", redirect_uri);
            println!("Keep the Client Secret safe. It cannot be recovered.");
        }
    }

    Ok(())
}
