pub mod gitseccomp;
pub mod gui;
pub mod handshake;
pub mod upload_pack;

use crate::{
    auth::{BasicAuth, User, unauthorized_response},
    get_repos_base, log_headers,
    repo_meta::RepositoryMetadataManager,
    sec::seccomp::setup_seccomp,
    validate::parse_repo_path,
    web::gitseccomp::SYSCALLS,
};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Query},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use handshake::handshake;
use landlock::{ABI, Access, AccessFs, PathBeneath, Ruleset};
use std::{
    collections::HashMap,
    fs::File,
    io::{Error, Write},
    net::SocketAddr,
    os::unix::process::CommandExt,
    path::Path as FsPath,
    process::{Command, Stdio},
};
use tokio::task::spawn_blocking;
use tracing::{debug, info, warn};

// --- ОШИБКА E0599 ИСПРАВЛЕНА ЗДЕСЬ ---
use landlock::{RulesetAttr, RulesetCreatedAttr, RulesetError};

const INVALID_REPO_PATH: &str = "Invalid repository path (expected owner/repo)";

pub enum HandlerError {
    Unauthorized,
    BadRequest(&'static str),
    Forbidden(&'static str),
    NotFound(&'static str),
}

impl IntoResponse for HandlerError {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => unauthorized_response().into_response(),
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "text/plain")],
                msg,
            )
                .into_response(),
            Self::Forbidden(msg) => (
                StatusCode::FORBIDDEN,
                [(header::CONTENT_TYPE, "text/plain")],
                msg,
            )
                .into_response(),
            Self::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain")],
                msg,
            )
                .into_response(),
        }
    }
}

async fn verify_auth(auth: &BasicAuth) -> Result<(), HandlerError> {
    let user_opt = match User::load(&crate::db::get(), &auth.username).await {
        Ok(user) => user,
        Err(e) => {
            warn!("Failed to load user '{}': {e}", auth.username);
            None
        }
    };
    if !User::verify_password(user_opt.as_ref(), &auth.password) {
        warn!("Auth failed: invalid password for user '{}'", auth.username);
        return Err(HandlerError::Unauthorized);
    }
    Ok(())
}

async fn check_authorization(
    addr: &SocketAddr,
    auth: &BasicAuth,
    owner: &str,
    repo_name: &str,
    is_push: bool,
) -> Result<(), HandlerError> {
    if owner.is_empty() || repo_name.is_empty() {
        warn!(%addr, user = %auth.username, INVALID_REPO_PATH);
        return Err(HandlerError::BadRequest(INVALID_REPO_PATH));
    }

    info!(%addr, user = %auth.username, repo = format!("{}/{}", owner, repo_name), "Request");

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let can_read = match metadata_mgr
        .can_access(owner, repo_name, Some(&auth.username))
        .await
    {
        Ok(access) => access,
        Err(e) => {
            warn!("Error checking repo access: {}", e);
            false
        }
    };

    if !can_read {
        warn!(%addr, user = %auth.username, owner = %owner, repo = %repo_name, "Not found or no access");
        // Не раскрываем существование приватного репозитория.
        return Err(HandlerError::NotFound("Repository not found"));
    }

    if is_push {
        if !crate::organizations::can_push_to_owner(&crate::db::get(), owner, &auth.username).await
        {
            warn!(%addr, user = %auth.username, owner = %owner, repo = %repo_name, "Forbidden: push access denied");
            return Err(HandlerError::Forbidden(
                "Push access denied: you are not the repository owner or organization member",
            ));
        }
        // Зеркала read-only: их обновляет только планировщик.
        match metadata_mgr.is_mirror(owner, repo_name).await {
            Ok(true) => {
                warn!(%addr, user = %auth.username, repo = %repo_name, "Forbidden: push to mirror");
                return Err(HandlerError::Forbidden(
                    "Push denied: repository is a read-only mirror",
                ));
            }
            Ok(false) => {}
            Err(e) => warn!("Failed to check mirror status for {owner}/{repo_name}: {e}"),
        }
    }

    Ok(())
}

// -------------------- HTTP обработчик (ВОССТАНОВЛЕН) --------------------
#[allow(clippy::implicit_hasher)]
pub async fn handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    auth: BasicAuth,
    Path(path): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, HandlerError> {
    debug!(%addr, "connected");

    verify_auth(&auth).await?;

    // Простой парсинг пути
    let is_handshake = path.ends_with("/info/refs");
    let is_receive = path.ends_with("/git-receive-pack");
    let is_upload = path.ends_with("/git-upload-pack");

    let repo_path = if is_handshake {
        path.strip_suffix("/info/refs").unwrap_or(&path)
    } else if is_receive {
        path.strip_suffix("/git-receive-pack").unwrap_or(&path)
    } else if is_upload {
        path.strip_suffix("/git-upload-pack").unwrap_or(&path)
    } else {
        &path
    };

    let Some((owner, repo_name)) = parse_repo_path(repo_path) else {
        warn!(%addr, user = %auth.username, "Invalid repository path: {repo_path}");
        return Err(HandlerError::BadRequest(INVALID_REPO_PATH));
    };
    let normalized_repo_path = format!("{owner}/{repo_name}");

    let is_push = is_receive
        || params
            .get("service")
            .is_some_and(|s| s == "git-receive-pack");

    check_authorization(&addr, &auth, owner, repo_name, is_push).await?;

    if !body.is_empty() {
        debug!("📨 Body size: {} bytes", body.len());
        log_headers(&headers);
    }

    let repos_base = get_repos_base();

    if is_handshake {
        let service_str = params.get("service").map_or("", String::as_str);
        if let Some(response) = handshake(&repos_base, service_str, &normalized_repo_path) {
            return Ok(response);
        }
    }

    if is_receive || is_upload {
        if is_upload {
            let full_repo_path = repos_base.join(owner).join(repo_name);
            if !full_repo_path.is_dir() {
                warn!("upload-pack requested for nonexistent repo: {normalized_repo_path}");
                return Err(HandlerError::NotFound("Repository not found"));
            }
            let body_vec = body.to_vec();
            let result =
                spawn_blocking(move || upload_pack::handle(&full_repo_path, &body_vec)).await;
            return Ok(upload_pack::into_response(result));
        }
        return Ok(handle_receive_pack(&normalized_repo_path, body, &repos_base).await);
    }

    Ok((StatusCode::OK, "OK").into_response())
}

// -------------------- Приём пака (push) --------------------
// Push пока обслуживает системный `git receive-pack`: нативный unpack, проверка
// связности и атомарное обновление refs ещё не реализованы (см. AGENTS.md).
async fn handle_receive_pack(repo_path: &str, body: Bytes, repos_base: &FsPath) -> Response {
    let Some((owner, repo)) = parse_repo_path(repo_path) else {
        return (StatusCode::NOT_FOUND, "Repository not found").into_response();
    };
    let full_repo_path = repos_base.join(owner).join(repo);

    if !full_repo_path.is_dir() {
        warn!("receive-pack requested for nonexistent repo: {repo_path}");
        return (StatusCode::NOT_FOUND, "Repository not found").into_response();
    }

    let full_repo_path_str = full_repo_path.to_string_lossy().to_string();
    let body_vec = body.to_vec();

    let result = spawn_blocking(move || {
        let mut cmd = Command::new("/usr/bin/git");
        cmd.arg("receive-pack")
            .arg("--stateless-rpc")
            .arg(&full_repo_path_str)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        unsafe {
            // PRE_EXEC (дочерний процесс, ДО exec)
            cmd.pre_exec(move || {
                let repo_fd = File::open(&full_repo_path_str)
                    .map_err(|e| Error::other(format!("Failed to open repo dir: {e}")))?;
                if apply_landlock_unsafe(&repo_fd).is_err() {
                    return Err(Error::other("landlock restrict failed"));
                }
                setup_seccomp(SYSCALLS);
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&body_vec)?;
        }

        child.wait_with_output()
    })
    .await
    .expect("spawn_blocking panicked");

    match result {
        Ok(output) => {
            if !output.status.success() {
                let stderr_str = String::from_utf8_lossy(&output.stderr);
                warn!(
                    "Git receive-pack failed (status {:?}): {}",
                    output.status.code(),
                    stderr_str
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, "text/plain")],
                    "Git process failed",
                )
                    .into_response();
            }

            if !output.stderr.is_empty() {
                warn!(
                    "Git receive-pack stderr: {:?}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }

            debug!("Git receive-pack stdout len: {}", output.stdout.len());

            (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        "application/x-git-receive-pack-result",
                    ),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                output.stdout,
            )
                .into_response()
        }
        Err(e) => {
            warn!("Git receive-pack execution failed: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
        }
    }
}

/// Безопасная версия применения landlock для вызова внутри `pre_exec`.
fn apply_landlock_unsafe(repo_fd: &File) -> Result<(), RulesetError> {
    let abi = ABI::from(9999);

    let access_all = AccessFs::from_all(abi);
    let access_read = AccessFs::ReadFile;
    let access_readexecute = AccessFs::ReadFile | AccessFs::Execute;
    let access_readwrite = AccessFs::ReadFile | AccessFs::WriteFile;

    let mut created = Ruleset::default().handle_access(access_all)?.create()?;

    created = created.add_rule(PathBeneath::new(repo_fd, access_all))?;

    for path in &[
        "/etc/ld.so.preload",
        "/etc/ld.so.cache",
        "/home/u_uu/.gitconfig",
        "/usr/share/locale/",
        "/sys/devices/system/cpu/online",
        "/proc/stat",
    ] {
        if let Ok(fd) = File::open(path) {
            created = created.add_rule(PathBeneath::new(fd, access_read))?;
        }
    }

    if let Ok(fd) = File::open("/dev/null") {
        created = created.add_rule(PathBeneath::new(fd, access_readwrite))?;
    }

    for path in &[
        "/usr/lib64/ld-linux-x86-64.so.2",
        "/usr/bin/git",
        "/usr/lib/",
    ] {
        if let Ok(fd) = File::open(path) {
            created = created.add_rule(PathBeneath::new(fd, access_readexecute))?;
        }
    }

    created.restrict_self()?;
    Ok(())
}
