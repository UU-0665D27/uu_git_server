pub mod repos;
pub mod session_store;
pub mod templates;

use crate::{
    auth::User,
    config::Config,
    git::create_bare_repo::create_bare_repo,
    repo_meta::{RepositoryMetadata, RepositoryMetadataManager, Visibility},
    validate::{is_valid_repo_name, is_valid_username},
    web::gui::{
        repos::{BlobContent, RepoInfo, TreeError, blob_view, format_size, scan_repos, tree_view},
        session_store::MongoSessionStore,
        templates::{
            BlobTemplate, Breadcrumb, DashboardTemplate, ErrorTemplate, FileEntryView,
            LoginTemplate, RegisterTemplate, RenderOr500, RepoEntry, RepoViewTemplate,
            SettingsTemplate, format_updated_label,
        },
    },
};
use axum::{
    Form, Json, Router,
    extract::{FromRequestParts, OptionalFromRequestParts, Path as AxumPath, Query, State},
    http::{StatusCode, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tower_sessions::{Expiry, Session, SessionManagerLayer, cookie::time::Duration};
use tracing::warn;

const SESSION_USER_KEY: &str = "user";

pub async fn build_router(config: &Config) -> anyhow::Result<Router> {
    let session_store = MongoSessionStore::new().await?;

    let session_layer = SessionManagerLayer::new(session_store)
        .with_secure(false) // выставить true, если GUI за TLS/HTTPS
        .with_expiry(Expiry::OnInactivity(Duration::hours(24)));

    let app = Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_form).post(login_submit))
        .route("/register", get(register_form).post(register_submit))
        .route("/logout", post(logout))
        .route("/repos", post(create_repo))
        .route("/repo/{owner}/{repo}", get(repo_view))
        .route("/repo/{owner}/{repo}/tree/{*path}", get(repo_tree))
        .route("/repo/{owner}/{repo}/blob/{*path}", get(repo_blob))
        .route("/repo/{owner}/{repo}/settings", get(repo_settings))
        .route(
            "/repo/{owner}/{repo}/settings/visibility",
            post(update_repo_visibility_form),
        )
        .route(
            "/api/repo/{owner}/{repo}/visibility",
            post(set_repo_visibility),
        )
        .route(
            "/api/repo/{owner}/{repo}/collaborators",
            post(add_collaborator),
        )
        .route(
            "/api/repo/{owner}/{repo}/collaborators/{username}",
            delete(remove_collaborator),
        )
        .layer(session_layer)
        .with_state(config.clone());

    Ok(app)
}

/// Extractor: требует активную сессию, иначе редиректит на /login
pub struct AuthUser(pub String);

impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = Redirect;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let session = Session::from_request_parts(parts, state)
            .await
            .map_err(|_| Redirect::to("/login"))?;

        match session.get::<String>(SESSION_USER_KEY).await {
            Ok(Some(user)) => Ok(Self(user)),
            _ => Err(Redirect::to("/login")),
        }
    }
}

/// Опциональная версия того же извлечения — используется там, где авторизация
/// не обязательна (например, дашборд доступен и анонимусам).
impl<S> OptionalFromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = Redirect;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        let Ok(session) = Session::from_request_parts(parts, state).await else {
            return Ok(None);
        };

        match session.get::<String>(SESSION_USER_KEY).await {
            Ok(Some(user)) => Ok(Some(Self(user))),
            _ => Ok(None),
        }
    }
}

async fn login_form(session: Session) -> Response {
    if session
        .get::<String>(SESSION_USER_KEY)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return Redirect::to("/").into_response();
    }
    Html(LoginTemplate { error: None }.render_or_500()).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn login_submit(session: Session, Form(form): Form<LoginForm>) -> Response {
    let loaded_user = match User::load(&crate::db::get(), &form.username).await {
        Ok(user) => user,
        Err(e) => {
            warn!("Failed to load user '{}': {e}", form.username);
            None
        }
    };
    let ok = loaded_user
        .as_ref()
        .is_some_and(|u| User::verify_password(Some(u), &form.password));

    if !ok {
        return Html(
            LoginTemplate {
                error: Some("Неверный логин или пароль".into()),
            }
            .render_or_500(),
        )
        .into_response();
    }

    if session
        .insert(SESSION_USER_KEY, form.username)
        .await
        .is_err()
    {
        return Html(
            LoginTemplate {
                error: Some("Внутренняя ошибка сессии".into()),
            }
            .render_or_500(),
        )
        .into_response();
    }

    Redirect::to("/").into_response()
}

async fn register_form(session: Session) -> Response {
    if session
        .get::<String>(SESSION_USER_KEY)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return Redirect::to("/").into_response();
    }
    Html(RegisterTemplate { error: None }.render_or_500()).into_response()
}

#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    password: String,
}

fn validate_username(username: &str) -> Result<(), &'static str> {
    if username == "public" {
        return Err("Логин 'public' зарезервирован");
    }
    if !is_valid_username(username) {
        return Err(
            "Логин должен быть от 1 до 64 символов и содержать только латинские буквы, цифры, '-', '_' и '.', не начинаясь и не заканчиваясь точкой",
        );
    }
    Ok(())
}

fn register_error(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Html(
            RegisterTemplate {
                error: Some(message.to_string()),
            }
            .render_or_500(),
        ),
    )
        .into_response()
}

async fn register_submit(session: Session, Form(form): Form<RegisterForm>) -> Response {
    if let Err(message) = validate_username(&form.username) {
        return register_error(message);
    }
    if form.password.len() < 8 {
        return register_error("Пароль должен быть не короче 8 символов");
    }

    match User::load(&crate::db::get(), &form.username).await {
        Ok(Some(_)) => return register_error("Пользователь с таким логином уже существует"),
        Ok(None) => {}
        Err(e) => {
            warn!("Failed to check user '{}': {e}", form.username);
            return register_error("Ошибка базы данных");
        }
    }

    if let Err(e) = User::create(&crate::db::get(), &form.username, &form.password).await {
        warn!("Failed to create user '{}': {e}", form.username);
        return register_error("Не удалось зарегистрировать пользователя");
    }

    if session
        .insert(SESSION_USER_KEY, form.username)
        .await
        .is_err()
    {
        warn!("Failed to create session after registration");
        return Redirect::to("/login").into_response();
    }

    Redirect::to("/").into_response()
}

async fn logout(session: Session) -> Redirect {
    let _ = session.delete().await;
    Redirect::to("/login")
}

async fn dashboard(State(config): State<Config>, user: Option<AuthUser>) -> Response {
    let username = user.map(|AuthUser(u)| u);
    render_dashboard(&config, username, None).await
}

async fn render_dashboard(
    config: &Config,
    username: Option<String>,
    error: Option<String>,
) -> Response {
    let all = scan_repos(&config.general.repos_base);
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        });
    let mut repos = Vec::new();
    let mut languages = BTreeSet::new();

    for info in all {
        let metadata = match metadata_mgr.get_metadata(&info.owner, &info.repo).await {
            Ok(metadata) => metadata,
            Err(e) => {
                warn!(
                    "Failed to load metadata for {}/{}: {e}",
                    info.owner, info.repo
                );
                continue;
            }
        };

        let access = match &username {
            Some(user) => {
                if info.owner == *user {
                    Some((true, user.as_str()))
                } else if RepositoryMetadataManager::metadata_allows(
                    &metadata,
                    &info.owner,
                    Some(user.as_str()),
                ) {
                    let ssh_user = if metadata.visibility == Visibility::Private {
                        user.as_str()
                    } else {
                        "public"
                    };
                    Some((false, ssh_user))
                } else {
                    None
                }
            }
            None => {
                if metadata.visibility == Visibility::Public {
                    Some((false, "public"))
                } else {
                    None
                }
            }
        };

        let Some((is_owner, ssh_user)) = access else {
            continue;
        };
        for language in &info.languages {
            languages.insert((*language).to_string());
        }
        repos.push(build_repo_entry(
            &info, &metadata, is_owner, ssh_user, config, now_ts,
        ));
    }

    repos.sort_by(|a, b| {
        b.updated_ts
            .cmp(&a.updated_ts)
            .then_with(|| a.path.cmp(&b.path))
    });

    Html(
        DashboardTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            repos,
            languages: languages.into_iter().collect(),
            error,
        }
        .render_or_500(),
    )
    .into_response()
}

fn avatar_initial(username: Option<&str>) -> String {
    username
        .and_then(|user| user.chars().next())
        .map_or('?', |ch| ch.to_ascii_uppercase())
        .to_string()
}

fn build_repo_entry(
    info: &RepoInfo,
    metadata: &RepositoryMetadata,
    is_owner: bool,
    ssh_user: &str,
    config: &Config,
    now_ts: i64,
) -> RepoEntry {
    let path = format!("{}/{}", info.owner, info.repo);
    RepoEntry {
        http_url: format!("http://{}:{}/{path}", config.http.host, config.http.port),
        ssh_url: format!(
            "ssh://{ssh_user}@{}:{}/{path}",
            config.ssh.host, config.ssh.port
        ),
        path,
        is_private: metadata.visibility == Visibility::Private,
        is_owner,
        languages: info.languages.iter().map(|l| (*l).to_string()).collect(),
        languages_csv: info.languages.join(","),
        updated_label: format_updated_label(info.updated_ts, now_ts),
        updated_ts: info.updated_ts,
    }
}

#[derive(Deserialize)]
struct CreateRepoForm {
    name: String,
}

fn validate_repo_name(name: &str) -> Result<(), &'static str> {
    if !is_valid_repo_name(name) {
        return Err(
            "Имя репозитория должно быть от 1 до 100 символов и содержать только латинские буквы, цифры, '-', '_' и '.', не начинаясь и не заканчиваясь точкой",
        );
    }
    Ok(())
}

async fn create_repo(
    AuthUser(username): AuthUser,
    State(config): State<Config>,
    Form(form): Form<CreateRepoForm>,
) -> Response {
    let name = form.name.trim();
    if let Err(message) = validate_repo_name(name) {
        return render_dashboard(&config, Some(username), Some(message.to_string())).await;
    }

    let path = config.general.repos_base.join(&username).join(name);
    if let Err(e) = create_bare_repo(&path) {
        warn!("Failed to create repository {}/{}: {e}", username, name);
        return render_dashboard(
            &config,
            Some(username),
            Some(format!("Не удалось создать репозиторий: {e}")),
        )
        .await;
    }

    Redirect::to("/").into_response()
}

// -------------------- Просмотр репозитория --------------------

/// Символы, которые можно оставлять в сегменте пути без percent-encoding.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

async fn repo_view(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    render_repo_view(
        &config,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        Vec::new(),
    )
    .await
}

async fn repo_tree(
    user: Option<AuthUser>,
    AxumPath((owner, repo, path)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let Some(components) = parse_tree_path(&path) else {
        return render_path_not_found();
    };
    render_repo_view(
        &config,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        components,
    )
    .await
}

async fn repo_blob(
    user: Option<AuthUser>,
    AxumPath((owner, repo, path)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let Some(components) = parse_tree_path(&path) else {
        return render_path_not_found();
    };
    render_repo_blob(
        &config,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        components,
    )
    .await
}

async fn render_repo_view(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<String>,
    components: Vec<String>,
) -> Response {
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };

    let repo_path = config.general.repos_base.join(owner).join(repo);
    let default_branch = read_default_branch(&repo_path);
    let view = match tree_view(&repo_path, &components) {
        Ok(view) => view,
        Err(TreeError::NoHead | TreeError::NotFound | TreeError::NotFile) => {
            return render_path_not_found();
        }
        Err(TreeError::NotDirectory) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Каталог не найден",
                "Path is not a directory",
            );
        }
        Err(TreeError::Other(error)) => {
            warn!("Failed to read tree for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось прочитать репозиторий",
            );
        }
    };

    let is_owner = username.as_deref().is_some_and(|user| user == owner);
    let is_private = metadata.visibility == Visibility::Private;
    let ssh_user = if is_private {
        username.as_deref().unwrap_or("public")
    } else {
        "public"
    };
    let (head_short_id, head_summary) = view.head.as_ref().map_or((None, None), |head| {
        (Some(head.short_id.clone()), Some(head.summary.clone()))
    });
    let empty = view.head.is_none();
    let breadcrumbs = build_breadcrumbs(owner, repo, &components);
    let parent_url = components
        .split_last()
        .map(|(_, parents)| tree_url(owner, repo, parents));

    let entries = view
        .entries
        .iter()
        .map(|entry| {
            let mut entry_components = components.clone();
            entry_components.push(entry.name.clone());
            let url = if entry.is_dir {
                tree_url(owner, repo, &entry_components)
            } else if entry.is_submodule {
                String::new()
            } else {
                blob_url(owner, repo, &entry_components)
            };
            FileEntryView {
                name: entry.name.clone(),
                url,
                is_dir: entry.is_dir,
                is_submodule: entry.is_submodule,
                size_label: entry.size.map_or_else(String::new, format_size),
            }
        })
        .collect();
    let path = format!("{owner}/{repo}");

    Html(
        RepoViewTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            default_branch,
            head_short_id,
            head_summary,
            breadcrumbs,
            parent_url,
            entries,
            empty,
            http_url: format!("http://{}:{}/{path}", config.http.host, config.http.port),
            ssh_url: format!(
                "ssh://{ssh_user}@{}:{}/{path}",
                config.ssh.host, config.ssh.port
            ),
        }
        .render_or_500(),
    )
    .into_response()
}

async fn render_repo_blob(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<String>,
    components: Vec<String>,
) -> Response {
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };

    let repo_path = config.general.repos_base.join(owner).join(repo);
    let default_branch = read_default_branch(&repo_path);
    let view = match blob_view(&repo_path, &components) {
        Ok(view) => view,
        Err(
            TreeError::NoHead | TreeError::NotFound | TreeError::NotDirectory | TreeError::NotFile,
        ) => {
            return render_path_not_found();
        }
        Err(TreeError::Other(error)) => {
            warn!("Failed to read file for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось прочитать файл",
            );
        }
    };

    let Some(file_name) = components.last().cloned() else {
        return render_path_not_found();
    };
    let parents = &components[..components.len() - 1];
    let mut breadcrumbs = build_breadcrumbs(owner, repo, parents);
    breadcrumbs.push(Breadcrumb {
        name: file_name.clone(),
        url: String::new(),
    });

    let size = view.size;
    let size_label = format_size(size);
    let is_symlink = view.is_symlink;
    let (content, notice) = match view.content {
        BlobContent::Text(content) => (Some(content), String::new()),
        BlobContent::Binary => (
            None,
            format!("Бинарный файл ({size_label}), содержимое не отображается."),
        ),
        BlobContent::TooLarge => (
            None,
            format!("Файл слишком большой для просмотра ({size_label})."),
        ),
    };

    let is_owner = username.as_deref().is_some_and(|user| user == owner);
    let is_private = metadata.visibility == Visibility::Private;
    let ssh_user = if is_private {
        username.as_deref().unwrap_or("public")
    } else {
        "public"
    };
    let (head_short_id, head_summary) = view.head.as_ref().map_or((None, None), |head| {
        (Some(head.short_id.clone()), Some(head.summary.clone()))
    });
    let path = format!("{owner}/{repo}");

    Html(
        BlobTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            default_branch,
            head_short_id,
            head_summary,
            breadcrumbs,
            file_name,
            size_label,
            content,
            notice,
            is_symlink,
            http_url: format!("http://{}:{}/{path}", config.http.host, config.http.port),
            ssh_url: format!(
                "ssh://{ssh_user}@{}:{}/{path}",
                config.ssh.host, config.ssh.port
            ),
        }
        .render_or_500(),
    )
    .into_response()
}

fn parse_tree_path(raw: &str) -> Option<Vec<String>> {
    let mut components = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains('\0') {
            return None;
        }
        components.push(part.to_string());
    }
    if components.is_empty() {
        None
    } else {
        Some(components)
    }
}

fn encode_repo_path(components: &[String]) -> String {
    components
        .iter()
        .map(|component| utf8_percent_encode(component, PATH_SEGMENT).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn tree_url(owner: &str, repo: &str, components: &[String]) -> String {
    if components.is_empty() {
        format!("/repo/{owner}/{repo}")
    } else {
        format!("/repo/{owner}/{repo}/tree/{}", encode_repo_path(components))
    }
}

fn blob_url(owner: &str, repo: &str, components: &[String]) -> String {
    format!("/repo/{owner}/{repo}/blob/{}", encode_repo_path(components))
}

fn build_breadcrumbs(owner: &str, repo: &str, components: &[String]) -> Vec<Breadcrumb> {
    let mut breadcrumbs = Vec::with_capacity(components.len());
    let mut accumulated = Vec::with_capacity(components.len());
    for component in components {
        accumulated.push(component.clone());
        breadcrumbs.push(Breadcrumb {
            name: component.clone(),
            url: tree_url(owner, repo, &accumulated),
        });
    }
    breadcrumbs
}

fn render_repo_not_found() -> Response {
    render_error_page(
        StatusCode::NOT_FOUND,
        "Репозиторий не найден",
        "Repository not found",
    )
}

fn render_path_not_found() -> Response {
    render_error_page(StatusCode::NOT_FOUND, "Файл не найден", "Path not found")
}

async fn ensure_read_access(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<&str>,
) -> Result<RepositoryMetadata, Response> {
    if !repo_exists(config, owner, repo) {
        return Err(render_repo_not_found());
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr.get_metadata(owner, repo).await {
        Ok(metadata) => {
            if RepositoryMetadataManager::metadata_allows(&metadata, owner, username) {
                Ok(metadata)
            } else {
                Err(render_repo_not_found())
            }
        }
        Err(e) => {
            warn!("Failed to check read access for {owner}/{repo}: {e}");
            Err(render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось проверить доступ к репозиторию",
            ))
        }
    }
}

// -------------------- Страница настроек репозитория --------------------

// TODO: добавить переименование репозитория, управление коллабораторами
// через HTML-формы и удаление репозитория.
// Сейчас со страницы настроек реализовано только переключение видимости.

#[derive(Deserialize, Default)]
struct SettingsQuery {
    saved: Option<String>,
}

#[derive(Deserialize)]
struct VisibilityForm {
    visibility: String,
}

async fn repo_settings(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Query(query): Query<SettingsQuery>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let metadata = match metadata_mgr.get_metadata(&owner, &repo).await {
        Ok(metadata) => metadata,
        Err(e) => {
            warn!("Failed to load metadata for {owner}/{repo}: {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить настройки репозитория",
            );
        }
    };

    let is_private = metadata.visibility == Visibility::Private;
    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    let default_branch = read_default_branch(&repo_path);
    let path = format!("{owner}/{repo}");
    let ssh_user = if is_private {
        username.as_str()
    } else {
        "public"
    };
    let message = match query.saved.as_deref() {
        Some("visibility") => Some("Видимость репозитория обновлена".to_string()),
        _ => None,
    };
    let http_url = format!("http://{}:{}/{path}", config.http.host, config.http.port);
    let ssh_url = format!(
        "ssh://{ssh_user}@{}:{}/{path}",
        config.ssh.host, config.ssh.port
    );

    Html(
        SettingsTemplate {
            avatar_initial: avatar_initial(Some(&username)),
            user: username,
            owner,
            repo,
            is_private,
            default_branch,
            collaborators: metadata.collaborators,
            http_url,
            ssh_url,
            message,
        }
        .render_or_500(),
    )
    .into_response()
}

async fn update_repo_visibility_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<VisibilityForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }

    let Some(visibility) = Visibility::parse(&form.visibility) else {
        return render_error_page(
            StatusCode::BAD_REQUEST,
            "Неверное значение",
            "Видимость должна быть public или private",
        );
    };

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr.set_visibility(&owner, &repo, visibility).await {
        Ok(()) => {
            Redirect::to(&format!("/repo/{owner}/{repo}/settings?saved=visibility")).into_response()
        }
        Err(e) => {
            warn!("Failed to update visibility for {owner}/{repo}: {e}");
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось обновить видимость репозитория",
            )
        }
    }
}

fn read_default_branch(repo_path: &Path) -> Option<String> {
    let head = std::fs::read_to_string(repo_path.join("HEAD")).ok()?;
    head.trim()
        .strip_prefix("ref: refs/heads/")
        .map(ToOwned::to_owned)
}

fn render_error_page(status: StatusCode, title: &str, message: &str) -> Response {
    (
        status,
        Html(
            ErrorTemplate {
                title: title.to_string(),
                message: message.to_string(),
            }
            .render_or_500(),
        ),
    )
        .into_response()
}

// -------------------- API обработчики --------------------

#[derive(Serialize, Deserialize)]
struct VisibilityRequest {
    visibility: String,
}

#[derive(Serialize, Deserialize)]
struct CollaboratorRequest {
    username: String,
}

#[derive(Serialize)]
struct ApiResponse {
    success: bool,
    message: String,
}

fn api_response(status: StatusCode, success: bool, message: impl Into<String>) -> Response {
    (
        status,
        Json(ApiResponse {
            success,
            message: message.into(),
        }),
    )
        .into_response()
}

fn repo_exists(config: &Config, owner: &str, repo: &str) -> bool {
    if !is_valid_username(owner) || !is_valid_repo_name(repo) {
        return false;
    }
    config.general.repos_base.join(owner).join(repo).is_dir()
}

#[derive(Clone, Copy)]
enum ManageAccessError {
    NotFound,
    Forbidden,
    Internal,
}

fn render_access_error(error: ManageAccessError) -> Response {
    match error {
        ManageAccessError::NotFound => render_error_page(
            StatusCode::NOT_FOUND,
            "Репозиторий не найден",
            "Repository not found",
        ),
        ManageAccessError::Forbidden => render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You are not the repository owner",
        ),
        ManageAccessError::Internal => render_error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Ошибка сервера",
            "Failed to check repository access",
        ),
    }
}

async fn check_repo_manage_access(
    config: &Config,
    owner: &str,
    repo: &str,
    username: &str,
) -> Result<(), ManageAccessError> {
    if !repo_exists(config, owner, repo) {
        return Err(ManageAccessError::NotFound);
    }
    if username == owner {
        return Ok(());
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr.get_metadata(owner, repo).await {
        Ok(metadata) => {
            let is_hidden_private = metadata.visibility == Visibility::Private
                && !RepositoryMetadataManager::metadata_allows(&metadata, owner, Some(username));
            if is_hidden_private {
                Err(ManageAccessError::NotFound)
            } else {
                Err(ManageAccessError::Forbidden)
            }
        }
        Err(e) => {
            warn!("Failed to check repository access for {owner}/{repo}: {e}");
            Err(ManageAccessError::Internal)
        }
    }
}

async fn ensure_repo_manage_access(
    config: &Config,
    owner: &str,
    repo: &str,
    username: &str,
) -> Result<(), Response> {
    check_repo_manage_access(config, owner, repo, username)
        .await
        .map_err(|error| match error {
            ManageAccessError::NotFound => {
                api_response(StatusCode::NOT_FOUND, false, "Repository not found")
            }
            ManageAccessError::Forbidden => api_response(
                StatusCode::FORBIDDEN,
                false,
                "You are not the repository owner",
            ),
            ManageAccessError::Internal => api_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                "Failed to check repository access",
            ),
        })
}

/// Установить видимость репозитория (только для владельца)
async fn set_repo_visibility(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Json(payload): Json<VisibilityRequest>,
) -> Response {
    if let Err(response) = ensure_repo_manage_access(&config, &owner, &repo, &username).await {
        return response;
    }

    let Some(visibility) = Visibility::parse(&payload.visibility) else {
        return api_response(
            StatusCode::BAD_REQUEST,
            false,
            "Invalid visibility value. Use 'public' or 'private'",
        );
    };

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr.set_visibility(&owner, &repo, visibility).await {
        Ok(()) => api_response(
            StatusCode::OK,
            true,
            format!("Repository set to {}", visibility.as_str()),
        ),
        Err(e) => api_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
            format!("Failed to update visibility: {e}"),
        ),
    }
}

/// Добавить коллаборатора (только для владельца)
async fn add_collaborator(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Json(payload): Json<CollaboratorRequest>,
) -> Response {
    if let Err(response) = ensure_repo_manage_access(&config, &owner, &repo, &username).await {
        return response;
    }
    if let Err(message) = validate_username(&payload.username) {
        return api_response(StatusCode::BAD_REQUEST, false, message);
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr
        .add_collaborator(&owner, &repo, &payload.username)
        .await
    {
        Ok(()) => api_response(
            StatusCode::OK,
            true,
            format!("User '{}' added as collaborator", payload.username),
        ),
        Err(e) => api_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
            format!("Failed to add collaborator: {e}"),
        ),
    }
}

/// Удалить коллаборатора (только для владельца)
async fn remove_collaborator(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, collaborator)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    if let Err(response) = ensure_repo_manage_access(&config, &owner, &repo, &username).await {
        return response;
    }
    if let Err(message) = validate_username(&collaborator) {
        return api_response(StatusCode::BAD_REQUEST, false, message);
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr
        .remove_collaborator(&owner, &repo, &collaborator)
        .await
    {
        Ok(()) => api_response(
            StatusCode::OK,
            true,
            format!("User '{collaborator}' removed from collaborators"),
        ),
        Err(e) => api_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
            format!("Failed to remove collaborator: {e}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tree_paths_and_rejects_traversal() {
        assert_eq!(
            parse_tree_path("src/main.rs"),
            Some(vec!["src".to_string(), "main.rs".to_string()])
        );
        assert_eq!(parse_tree_path("src"), Some(vec!["src".to_string()]));
        assert_eq!(parse_tree_path(""), None);
        assert_eq!(parse_tree_path("a//b"), None);
        assert_eq!(parse_tree_path("../etc/passwd"), None);
        assert_eq!(parse_tree_path("a/./b"), None);
        assert_eq!(parse_tree_path("a/\0/b"), None);
    }

    #[test]
    fn encodes_path_segments_for_urls() {
        let components = vec!["src".to_string(), "a b#c?.rs".to_string()];
        assert_eq!(encode_repo_path(&components), "src/a%20b%23c%3F.rs");
        assert_eq!(tree_url("alice", "repo", &[]), "/repo/alice/repo");
        assert_eq!(
            tree_url("alice", "repo", &components),
            "/repo/alice/repo/tree/src/a%20b%23c%3F.rs"
        );
        assert_eq!(
            blob_url("alice", "repo", &components),
            "/repo/alice/repo/blob/src/a%20b%23c%3F.rs"
        );
    }

    #[test]
    fn builds_cumulative_breadcrumbs() {
        let components = vec!["src".to_string(), "web".to_string()];
        let crumbs = build_breadcrumbs("alice", "repo", &components);
        assert_eq!(crumbs.len(), 2);
        assert_eq!(crumbs[0].name, "src");
        assert_eq!(crumbs[0].url, "/repo/alice/repo/tree/src");
        assert_eq!(crumbs[1].name, "web");
        assert_eq!(crumbs[1].url, "/repo/alice/repo/tree/src/web");
    }
}
