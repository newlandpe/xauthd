use sea_orm::entity::prelude::*;
use sea_orm::{ActiveModelTrait, DatabaseConnection, QueryOrder, Set, TransactionTrait};

use crate::db::entities::sessions::{ActiveModel, Column, Entity, Model};

pub struct SessionRepository {
    db: DatabaseConnection,
}

impl SessionRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn create(
        &self,
        user_id: i64,
        token: &str,
        ip: &str,
        expires_in_sec: i64,
    ) -> Result<(), DbErr> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let new_session = ActiveModel {
            user_id: Set(user_id),
            session_token: Set(token.to_owned()),
            ip_address: Set(ip.to_owned()),
            created_at: Set(now),
            expires_at: Set(now + expires_in_sec),
            ..Default::default()
        };
        new_session.insert(&self.db).await?;
        Ok(())
    }

    pub async fn get(&self, token: &str) -> Result<Option<Model>, DbErr> {
        Entity::find()
            .filter(Column::SessionToken.eq(token))
            .one(&self.db)
            .await
    }

    pub async fn by_connection(&self, connection: &str) -> Result<Option<Model>, DbErr> {
        Entity::find()
            .filter(Column::ProxyConnection.eq(connection))
            .one(&self.db)
            .await
    }

    pub async fn list_active_for_user(&self, user_id: i64, now: i64) -> Result<Vec<Model>, DbErr> {
        Entity::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::ExpiresAt.gt(now))
            .order_by_desc(Column::CreatedAt)
            .all(&self.db)
            .await
    }

    pub async fn get_for_user(
        &self,
        user_id: i64,
        session_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        Entity::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::Id.eq(session_id))
            .one(&self.db)
            .await
    }

    pub async fn delete_for_user_except_current(
        &self,
        user_id: i64,
        session_id: i64,
        current_token: &str,
        now: i64,
    ) -> Result<bool, DbErr> {
        let result = Entity::delete_many()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::Id.eq(session_id))
            .filter(Column::SessionToken.ne(current_token))
            .filter(Column::ExpiresAt.gt(now))
            .exec(&self.db)
            .await?;
        Ok(result.rows_affected == 1)
    }

    // Replace the previous binding atomically. A concurrent logout must never
    // recreate a deleted session or leave a half-completed transfer.
    pub async fn bind_connection(&self, token: &str, connection: &str) -> Result<bool, DbErr> {
        let txn = self.db.begin().await?;
        Entity::update_many()
            .col_expr(Column::ProxyConnection, Expr::value(Option::<String>::None))
            .filter(Column::ProxyConnection.eq(connection))
            .exec(&txn)
            .await?;
        let result = Entity::update_many()
            .col_expr(Column::ProxyConnection, Expr::value(connection.to_owned()))
            .filter(Column::SessionToken.eq(token))
            .exec(&txn)
            .await?;
        if result.rows_affected != 1 {
            txn.rollback().await?;
            return Ok(false);
        }
        txn.commit().await?;
        Ok(true)
    }

    pub async fn delete_binding(&self, id: i64, connection: &str) -> Result<bool, DbErr> {
        let deleted = Entity::delete_many()
            .filter(Column::Id.eq(id))
            .filter(Column::ProxyConnection.eq(connection))
            .exec(&self.db)
            .await?;
        Ok(deleted.rows_affected == 1)
    }

    pub async fn delete(&self, token: &str) -> Result<(), DbErr> {
        if let Some(session) = self.get(token).await? {
            Entity::delete_by_id(session.id).exec(&self.db).await?;
        }
        Ok(())
    }

    pub async fn delete_other_sessions(
        &self,
        user_id: i64,
        current_token: &str,
    ) -> Result<u64, DbErr> {
        let result = Entity::delete_many()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::SessionToken.ne(current_token))
            .exec(&self.db)
            .await?;
        Ok(result.rows_affected)
    }
}
