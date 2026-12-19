#![deny(clippy::all, clippy::pedantic, clippy::nursery, clippy::perf)]
// Внутренние модули выставлены публично ради unit-тестов, фаззинга и тонкого main.rs.
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod auth;
pub mod config;
pub mod db;
pub mod git;
pub mod gpg;
pub mod issues;
pub mod mirror;
pub mod organizations;
pub mod pull_requests;
pub mod repo_meta;
pub mod sec;
pub mod ssh;
pub mod validate;
pub mod web;

use axum::http::HeaderMap;
use std::{path::PathBuf, sync::OnceLock};
use tracing::debug;

// Глобальное хранилище базовой директории
static REPOS_BASE: OnceLock<PathBuf> = OnceLock::new();

/// Инициализирует базовую директорию репозиториев (один раз за процесс).
pub fn init_repos_base(path: PathBuf) {
    REPOS_BASE.set(path).expect("REPOS_BASE already set");
}

/// Возвращает инициализированную базовую директорию репозиториев.
pub fn get_repos_base() -> PathBuf {
    REPOS_BASE.get().expect("REPOS_BASE is not set").clone()
}

pub fn log_headers(headers: &HeaderMap) {
    for (name, value) in headers {
        debug!("   {}: {:?}", name, value);
    }
}
