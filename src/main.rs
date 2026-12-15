#![deny(clippy::all, clippy::pedantic, clippy::nursery, clippy::perf)]

use axum::{Router, extract::DefaultBodyLimit, routing::any, serve};
use std::{net::SocketAddr, path::Path};
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use uu_git_server::{
    auth, config, config::Config, db, init_repos_base, mirror, repo_meta, ssh, web, web::handler,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Настройка логирования
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let config = config::load_or_create_config();

    // Инициализируем MongoDB и переносим данные из старых файлов, если они есть
    db::init(&config).await?;
    // Импорт старых пользователей из фиксированного каталога ./users, если он есть.
    auth::User::migrate_from_dir(Path::new("users")).await?;
    repo_meta::RepositoryMetadataManager::migrate_from_files(&config.general.repos_base).await?;
    // Администратор из секции [admin] конфига (создаётся один раз).
    auth::User::ensure_admin(&config.admin).await?;

    // Сохраняем базовую директорию в глобальную переменную
    init_repos_base(config.general.repos_base.clone());

    // Фоновый планировщик pull-зеркал
    mirror::spawn(config.clone());

    let http_config = config.clone();
    let ssh_config = config;

    // HTTP сервер: Git Smart HTTP + GUI/API на одном порту
    let http_handle = tokio::spawn(async move {
        if let Err(e) = run_http_server(http_config).await {
            error!("HTTP server error: {e:#}");
        }
    });

    // SSH сервер
    let ssh_handle = tokio::spawn(async move {
        if let Err(e) = ssh::run_ssh_server(ssh_config).await {
            error!("SSH server error: {e:#}");
        }
    });

    // Ждём, пока упадёт/остановится любой из серверов
    tokio::select! {
        _ = http_handle => {
            error!("HTTP server stopped");
        }
        _ = ssh_handle => {
            error!("SSH server stopped");
        }
    }

    Ok(())
}

async fn run_http_server(config: Config) -> anyhow::Result<()> {
    let gui_app = web::gui::build_router(&config).await?;
    let app = Router::new()
        .route("/{*path}", any(handler))
        .layer(DefaultBodyLimit::max(1024 * 1024 * 1024)) // 1 GiB
        .merge(gui_app);

    let addr = format!("{}:{}", config.http.host, config.http.port);
    let listener = TcpListener::bind(&addr).await?;

    info!(
        repos_base = %config.general.repos_base.display(),
        addr = addr,
        mongodb_db = %config.mongodb.db,
        "🌐 HTTP (Git + GUI) server listening",
    );

    serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
