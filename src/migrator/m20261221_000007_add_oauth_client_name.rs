use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(OAuthClients::Table)
                    .add_column(
                        ColumnDef::new(OAuthClients::Name)
                            .string()
                            .not_null()
                            .default(""),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(OAuthClients::Table)
                    .drop_column(OAuthClients::Name)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum OAuthClients {
    #[sea_orm(iden = "oauth_clients")]
    Table,
    Name,
}
