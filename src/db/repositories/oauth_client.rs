use sea_orm::entity::prelude::*;
use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};
use sha2::{Digest, Sha256};
use std::fmt::Write;

use crate::db::entities::oauth_clients::{ActiveModel, Column, Entity, Model};
use crate::protocol::constant_time_eq;

const SECRET_HASH_PREFIX: &str = "sha256:";

fn hash_client_secret(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    let mut out = String::with_capacity(SECRET_HASH_PREFIX.len() + digest.len() * 2);
    out.push_str(SECRET_HASH_PREFIX);
    for byte in digest {
        let _ = write!(out, "{:02x}", byte);
    }
    out
}

pub struct OAuthClientRepository {
    db: DatabaseConnection,
}

impl OAuthClientRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn get(&self, client_id: &str) -> Result<Option<Model>, DbErr> {
        Entity::find()
            .filter(Column::ClientId.eq(client_id))
            .one(&self.db)
            .await
    }

    pub async fn validate(&self, client_id: &str, client_secret: &str) -> Result<bool, DbErr> {
        match self.get(client_id).await? {
            Some(c) if c.client_secret.starts_with(SECRET_HASH_PREFIX) => {
                let candidate = hash_client_secret(client_secret);
                Ok(constant_time_eq(
                    c.client_secret.as_bytes(),
                    candidate.as_bytes(),
                ))
            }
            Some(c) => Ok(constant_time_eq(
                c.client_secret.as_bytes(),
                client_secret.as_bytes(),
            )),
            None => Ok(false),
        }
    }

    pub async fn create(
        &self,
        name: &str,
        client_id: &str,
        client_secret: &str,
        redirect_uris: &str,
    ) -> Result<(), DbErr> {
        let new_client = ActiveModel {
            name: Set(name.to_owned()),
            client_id: Set(client_id.to_owned()),
            client_secret: Set(hash_client_secret(client_secret)),
            redirect_uris: Set(redirect_uris.to_owned()),
            ..Default::default()
        };
        new_client.insert(&self.db).await?;
        Ok(())
    }
}
