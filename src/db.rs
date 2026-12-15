use crate::config::Config;
use anyhow::Context;
use mongodb::{
    Client, Database,
    bson::{Document, doc},
    options::{ClientOptions, Credential, ServerAddress},
};
use std::sync::OnceLock;

static DB: OnceLock<Database> = OnceLock::new();

/// Подключается к MongoDB и сохраняет базу как глобальный singleton.
pub async fn init(config: &Config) -> anyhow::Result<()> {
    let database = connect(config).await?;
    DB.set(database)
        .map_err(|_| anyhow::anyhow!("MongoDB database is already initialized"))?;
    Ok(())
}

/// Создаёт клиент MongoDB из полей конфигурации, проверяет соединение и возвращает базу.
pub async fn connect(config: &Config) -> anyhow::Result<Database> {
    let mut options = ClientOptions::builder()
        .hosts(vec![ServerAddress::Tcp {
            host: config.mongodb.host.clone(),
            port: Some(config.mongodb.port),
        }])
        .app_name("uu_git_server".to_string())
        .build();

    if !config.mongodb.user.is_empty() {
        let credential = Credential::builder()
            .username(config.mongodb.user.clone())
            .password(config.mongodb.password.clone())
            .source(config.mongodb.auth_source.clone())
            .build();
        options.credential = Some(credential);
    }

    let client = Client::with_options(options).context("Failed to create MongoDB client")?;
    let database = client.database(&config.mongodb.db);
    database
        .run_command(doc! { "ping": 1 })
        .await
        .context("Failed to ping MongoDB")?;

    Ok(database)
}

/// Возвращает инициализированную базу MongoDB.
pub fn get() -> Database {
    DB.get()
        .expect("MongoDB database is not initialized")
        .clone()
}

#[must_use]
pub fn users_collection(db: &Database) -> mongodb::Collection<Document> {
    db.collection("users")
}

#[must_use]
pub fn repo_metadata_collection(db: &Database) -> mongodb::Collection<Document> {
    db.collection("repo_metadata")
}
