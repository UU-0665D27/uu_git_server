pub mod diff;
pub mod repos;
pub mod session_store;
pub mod templates;

use crate::{
    auth::User,
    config::Config,
    git::create_bare_repo::create_bare_repo,
    gpg::{CommitSignature, GpgKeyInfo, KeyRing, SignatureStatus, SignerId, parse_public_key},
    issues::{
        Issue, IssueComment, IssueManager, IssueState, can_edit_comment_as, can_modify_issue_as,
        parse_comment_id, validate_comment_body, validate_issue_fields,
    },
    mirror,
    organizations::{
        OrgRole, Organization, OrganizationManager, find_owner_conflict, is_organization_member,
        is_owner_manager, resolve_owner_name, validate_avatar_url, validate_description,
        validate_display_name, validate_organization_name,
    },
    pull_requests::{
        PullComment, PullRequest, PullRequestManager, PullState, can_edit_pull_comment_as,
        can_merge_pull, can_modify_pull_as, validate_pull_branches_for, validate_pull_comment_body,
        validate_pull_fields,
    },
    repo_meta::{
        ForkOrigin, MirrorConfig, RepositoryMetadata, RepositoryMetadataManager, Visibility,
    },
    validate::{is_valid_repo_name, is_valid_username},
    web::gui::{
        repos::{
            BlobContent, BrowseRef, CommitSummary, HeadInfo, RepoInfo, TreeEntry, TreeError,
            TreeView, blob_view_at, format_size, history_view, scan_repos, tree_view_at,
        },
        session_store::MongoSessionStore,
        templates::{
            AdminOrgView, AdminRepoView, AdminTemplate, AdminUserView, BlobTemplate,
            BranchOptionView, Breadcrumb, CommitDiffTemplate, CommitEntryView, CommitRefView,
            CommitSignatureView, CommitsTemplate, CompareTemplate, DashboardTemplate, DiffHunkView,
            DiffLineView, DiffSummaryView, ErrorTemplate, FileDiffView, FileEntryView,
            ForkFormTemplate, ForkLinkView, IssueCommentFormTemplate, IssueCommentRevisionView,
            IssueCommentView, IssueEntryView, IssueFormTemplate, IssueTabView, IssueTemplate,
            IssuesTemplate, LanguageView, LoginTemplate, MirrorView, OrganizationCardView,
            OrganizationMemberView, OrganizationSettingsMemberView, OrganizationSettingsTemplate,
            OrganizationTemplate, OrganizationsTemplate, PullBranchOptionView,
            PullCommentFormTemplate, PullEntryView, PullFormTemplate, PullTabView, PullTemplate,
            PullsTemplate, RegisterTemplate, RenderOr500, RepoActionView, RepoEntry,
            RepoViewTemplate, SettingsTemplate, UpstreamBranchView, UserSettingsTemplate,
            format_time_label, format_updated_label,
        },
    },
};
use axum::{
    Form, Json, Router,
    extract::{
        FromRequestParts, OptionalFromRequestParts, Path as AxumPath, Query, RawQuery, State,
    },
    http::{HeaderMap, StatusCode, header::HOST, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gix::bstr::ByteSlice;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashSet},
    fmt::Write as _,
    time::{SystemTime, UNIX_EPOCH},
};
use tower_sessions::{Expiry, Session, SessionManagerLayer, cookie::time::Duration};
use tracing::{info, warn};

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
        .merge(organization_routes())
        .route("/settings", get(user_settings_page))
        .route("/settings/password", post(user_change_password))
        .merge(user_key_routes())
        .merge(admin_routes())
        .route("/repo/{owner}/{repo}", get(repo_view))
        .route("/repo/{owner}/{repo}/commits", get(repo_commits))
        .merge(issue_routes())
        .merge(pull_request_routes())
        .route("/repo/{owner}/{repo}/commit/{rev}", get(repo_commit_view))
        .route(
            "/repo/{owner}/{repo}/commit/{rev}/diff",
            get(repo_commit_diff),
        )
        .route("/repo/{owner}/{repo}/compare", get(repo_compare))
        .route(
            "/repo/{owner}/{repo}/commit/{rev}/tree/{*path}",
            get(repo_commit_tree),
        )
        .route(
            "/repo/{owner}/{repo}/commit/{rev}/blob/{*path}",
            get(repo_commit_blob),
        )
        .route("/repo/{owner}/{repo}/tree/{*path}", get(repo_tree))
        .route("/repo/{owner}/{repo}/blob/{*path}", get(repo_blob))
        .route(
            "/repo/{owner}/{repo}/fork",
            get(fork_form).post(fork_submit),
        )
        .route("/repo/{owner}/{repo}/settings", get(repo_settings))
        .route(
            "/repo/{owner}/{repo}/settings/actions",
            post(update_repo_action_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/visibility",
            post(update_repo_visibility_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/default-branch",
            post(set_default_branch_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/mirror",
            post(update_mirror_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/mirror/delete",
            post(delete_mirror_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/mirror/sync",
            post(sync_mirror_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/mirror/branches/add",
            post(add_mirror_branch_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/mirror/branches/remove",
            post(remove_mirror_branch_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/transfer",
            post(transfer_repo_form),
        )
        .route(
            "/repo/{owner}/{repo}/settings/delete",
            post(delete_repo_form),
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

fn issue_routes() -> Router<Config> {
    Router::new()
        .route(
            "/repo/{owner}/{repo}/issues",
            get(issues_list).post(issue_create_submit),
        )
        .route("/repo/{owner}/{repo}/issues/new", get(issue_new_form))
        .route("/repo/{owner}/{repo}/issues/{number}", get(issue_view))
        .route(
            "/repo/{owner}/{repo}/issues/{number}/edit",
            get(issue_edit_form).post(issue_edit_submit),
        )
        .route(
            "/repo/{owner}/{repo}/issues/{number}/comments",
            post(issue_comment_submit),
        )
        .route(
            "/repo/{owner}/{repo}/issues/{number}/comments/{comment_id}/edit",
            get(issue_comment_edit_form).post(issue_comment_edit_submit),
        )
        .route(
            "/repo/{owner}/{repo}/issues/{number}/comments/{comment_id}/delete",
            post(issue_comment_delete_submit),
        )
        .route(
            "/repo/{owner}/{repo}/issues/{number}/state",
            post(issue_state_submit),
        )
}

fn pull_request_routes() -> Router<Config> {
    Router::new()
        .route(
            "/repo/{owner}/{repo}/pulls",
            get(pulls_list).post(pull_create_submit),
        )
        .route("/repo/{owner}/{repo}/pulls/new", get(pull_new_form))
        .route("/repo/{owner}/{repo}/pulls/{number}", get(pull_view))
        .route(
            "/repo/{owner}/{repo}/pulls/{number}/edit",
            get(pull_edit_form).post(pull_edit_submit),
        )
        .route(
            "/repo/{owner}/{repo}/pulls/{number}/comments",
            post(pull_comment_submit),
        )
        .route(
            "/repo/{owner}/{repo}/pulls/{number}/comments/{comment_id}/edit",
            get(pull_comment_edit_form).post(pull_comment_edit_submit),
        )
        .route(
            "/repo/{owner}/{repo}/pulls/{number}/comments/{comment_id}/delete",
            post(pull_comment_delete_submit),
        )
        .route(
            "/repo/{owner}/{repo}/pulls/{number}/state",
            post(pull_state_submit),
        )
        .route(
            "/repo/{owner}/{repo}/pulls/{number}/merge",
            post(pull_merge_submit),
        )
}

fn admin_routes() -> Router<Config> {
    Router::new()
        .route("/admin", get(admin_page))
        .route("/admin/users", post(admin_create_user))
        .route(
            "/admin/users/{username}/password",
            post(admin_reset_password),
        )
        .route("/admin/users/{username}/admin", post(admin_toggle_admin))
        .route("/admin/users/{username}/keys", post(admin_add_key))
        .route(
            "/admin/users/{username}/keys/delete",
            post(admin_remove_key),
        )
        .route("/admin/mirrors", post(admin_create_mirror_repo))
        .route("/admin/mirrors/auto", post(admin_create_auto_mirror_repo))
        .route(
            "/admin/repos/{owner}/{repo}/delete",
            post(admin_delete_repo),
        )
        .route(
            "/admin/repos/{owner}/{repo}/mirror/sync",
            post(admin_sync_mirror),
        )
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

    match find_owner_conflict(&crate::db::get(), &form.username).await {
        Ok(Some(conflict)) => return register_error(conflict.message()),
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

#[derive(Deserialize, Default)]
struct DashboardQuery {
    msg: Option<String>,
}

async fn dashboard(
    State(config): State<Config>,
    headers: HeaderMap,
    user: Option<AuthUser>,
    Query(query): Query<DashboardQuery>,
) -> Response {
    let username = user.map(|AuthUser(u)| u);
    let message = query.msg.filter(|message| !message.is_empty());
    let authority = request_authority(&headers, &config);
    render_dashboard(&config, &authority, username, message, None).await
}

async fn render_dashboard(
    config: &Config,
    authority: &str,
    username: Option<String>,
    message: Option<String>,
    error: Option<String>,
) -> Response {
    let all = scan_repos(&config.general.repos_base);
    let admin = match &username {
        Some(user) => is_admin(user).await,
        None => false,
    };
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let organizations = load_all_organizations().await;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        });
    let mut repos = Vec::new();
    let mut languages = BTreeSet::new();

    for info in &all {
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
        if !metadata_mgr
            .metadata_access_allowed(&metadata, &info.owner, username.as_deref())
            .await
        {
            continue;
        }
        let owner_org = organizations
            .iter()
            .find(|organization| organization.name == info.owner);
        let role = match (&username, owner_org) {
            (Some(user), Some(organization)) => organization.role_of(user),
            _ => None,
        };
        let ssh_user = username.as_deref().unwrap_or("public");
        let access_label = dashboard_access_label(username.as_deref(), admin, &info.owner, role);
        for language in &info.languages {
            languages.insert(language.name.to_string());
        }
        repos.push(build_repo_entry(
            info,
            &metadata,
            &access_label,
            ssh_user,
            config,
            authority,
            now_ts,
        ));
    }

    repos.sort_by(|a, b| {
        b.updated_ts
            .cmp(&a.updated_ts)
            .then_with(|| a.path.cmp(&b.path))
    });

    let my_organizations: Vec<&Organization> = username.as_ref().map_or_else(Vec::new, |user| {
        organizations
            .iter()
            .filter(|organization| organization.is_member(user))
            .collect()
    });
    let organization_cards = my_organizations
        .iter()
        .map(|organization| organization_card(organization, &all, username.as_deref()))
        .collect();
    let mut repo_owners = Vec::new();
    if let Some(user) = &username {
        repo_owners.push(user.clone());
        for organization in &my_organizations {
            repo_owners.push(organization.name.clone());
        }
    }

    Html(
        DashboardTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: admin,
            repos,
            languages: languages.into_iter().collect(),
            organizations: organization_cards,
            repo_owners,
            message,
            error,
        }
        .render_or_500(),
    )
    .into_response()
}

fn dashboard_access_label(
    username: Option<&str>,
    admin: bool,
    owner: &str,
    role: Option<OrgRole>,
) -> String {
    if username == Some(owner) {
        "владелец".to_string()
    } else if let Some(role) = role {
        role.label().to_string()
    } else if admin {
        "администратор".to_string()
    } else {
        "только чтение".to_string()
    }
}

fn org_initial(name: &str) -> String {
    name.chars()
        .next()
        .map_or('?', |ch| ch.to_ascii_uppercase())
        .to_string()
}

fn organization_card(
    organization: &Organization,
    repos: &[RepoInfo],
    username: Option<&str>,
) -> OrganizationCardView {
    OrganizationCardView {
        name: organization.name.clone(),
        display_name: organization.display_name.clone(),
        description: organization.description.clone(),
        avatar_url: organization.avatar_url.clone(),
        avatar_initial: org_initial(&organization.display_name),
        member_count: organization.members.len(),
        repo_count: repos
            .iter()
            .filter(|repo| repo.owner == organization.name)
            .count(),
        role_label: username
            .and_then(|user| organization.role_of(user))
            .map(|role| role.label().to_string()),
    }
}

/// Проверяет, является ли пользователь администратором.
async fn is_admin(username: &str) -> bool {
    User::is_admin_user(&crate::db::get(), username).await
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
    access_label: &str,
    ssh_user: &str,
    config: &Config,
    authority: &str,
    now_ts: i64,
) -> RepoEntry {
    let path = format!("{}/{}", info.owner, info.repo);
    let (http_url, ssh_url) = clone_urls(config, authority, &info.owner, &info.repo, ssh_user);
    let (public_http_url, public_ssh_url) =
        public_clone_urls(config, authority, &info.owner, &info.repo);
    RepoEntry {
        http_url,
        ssh_url,
        public_http_url,
        public_ssh_url,
        path,
        is_private: metadata.visibility == Visibility::Private,
        access_label: access_label.to_string(),
        languages: info
            .languages
            .iter()
            .map(|language| LanguageView {
                name: language.name.to_string(),
                percent: language.percent,
            })
            .collect(),
        languages_csv: info
            .languages
            .iter()
            .map(|language| language.name)
            .collect::<Vec<_>>()
            .join(","),
        updated_label: format_updated_label(info.updated_ts, now_ts),
        updated_ts: info.updated_ts,
    }
}

#[derive(Deserialize)]
struct CreateRepoForm {
    name: String,
    #[serde(default)]
    owner: Option<String>,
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
    headers: HeaderMap,
    Form(form): Form<CreateRepoForm>,
) -> Response {
    let name = form.name.trim();
    let authority = request_authority(&headers, &config);
    if let Err(message) = validate_repo_name(name) {
        return render_dashboard(
            &config,
            &authority,
            Some(username),
            None,
            Some(message.to_string()),
        )
        .await;
    }
    let owner = form
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|owner| !owner.is_empty())
        .unwrap_or(&username)
        .to_string();
    let db = crate::db::get();
    let owner_allowed = if owner == username {
        true
    } else {
        match OrganizationManager::new(db).load(&owner).await {
            Ok(Some(organization)) => {
                organization.is_member(&username) || is_admin(&username).await
            }
            Ok(None) => false,
            Err(e) => {
                warn!("Failed to load repository owner '{owner}': {e}");
                false
            }
        }
    };
    if !owner_allowed {
        return render_dashboard(
            &config,
            &authority,
            Some(username),
            None,
            Some(
                "Можно создать репозиторий только от своего имени или от имени организации, где вы состоите"
                    .to_string(),
            ),
        )
        .await;
    }

    if let Err(message) = create_repo_directory(&config, &owner, name) {
        return render_dashboard(&config, &authority, Some(username), None, Some(message)).await;
    }

    Redirect::to("/").into_response()
}

async fn fork_owner_choices(username: &str) -> Vec<String> {
    let admin = is_admin(username).await;
    let mut owners = vec![username.to_string()];
    for organization in load_all_organizations().await {
        if (admin || organization.is_member(username))
            && !owners.iter().any(|existing| existing == &organization.name)
        {
            owners.push(organization.name);
        }
    }
    owners
}

async fn fork_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    let metadata = match ensure_read_access(&config, &owner, &repo, Some(&username)).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let owners = fork_owner_choices(&username).await;
    let admin = is_admin(&username).await;
    let template = ForkFormTemplate {
        user: username.clone(),
        avatar_initial: avatar_initial(Some(&username)),
        is_admin: admin,
        owner: owner.clone(),
        repo: repo.clone(),
        is_private: metadata.visibility == Visibility::Private,
        owners,
        name_value: repo.clone(),
        action_url: format!("/repo/{owner}/{repo}/fork"),
        cancel_url: format!("/repo/{owner}/{repo}"),
        error: None,
    };
    Html(template.render_or_500()).into_response()
}

async fn resolve_fork_destination(
    config: &Config,
    metadata_mgr: &RepositoryMetadataManager,
    username: &str,
    admin: bool,
    raw_owner: &str,
    name: &str,
) -> Result<String, (String, StatusCode)> {
    let target_owner = if raw_owner == username {
        username.to_string()
    } else {
        match OrganizationManager::new(crate::db::get())
            .load(raw_owner)
            .await
        {
            Ok(Some(organization)) if admin || organization.is_member(username) => {
                organization.name
            }
            Ok(Some(_)) => {
                return Err((
                    "Можно создать форк только от своего имени или от имени организации, где вы состоите"
                        .to_string(),
                    StatusCode::FORBIDDEN,
                ));
            }
            Ok(None) => {
                return Err(("Владелец не найден".to_string(), StatusCode::BAD_REQUEST));
            }
            Err(error) => {
                warn!("Failed to load fork owner '{raw_owner}': {error}");
                return Err((
                    "Не удалось проверить владельца".to_string(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                ));
            }
        }
    };

    if !is_valid_username(&target_owner) || target_owner == "public" {
        return Err((
            "Недопустимое имя владельца форка".to_string(),
            StatusCode::BAD_REQUEST,
        ));
    }

    if repo_exists(config, &target_owner, name) {
        return Err((
            format!("У владельца {target_owner} уже есть репозиторий с именем {name}"),
            StatusCode::BAD_REQUEST,
        ));
    }
    match metadata_mgr.has_metadata(&target_owner, name).await {
        Ok(false) => Ok(target_owner),
        Ok(true) => Err((
            format!("У владельца {target_owner} уже есть репозиторий с именем {name}"),
            StatusCode::BAD_REQUEST,
        )),
        Err(error) => {
            warn!("Failed to check fork destination {target_owner}/{name}: {error}");
            Err((
                "Не удалось проверить метаданные нового репозитория".to_string(),
                StatusCode::INTERNAL_SERVER_ERROR,
            ))
        }
    }
}

async fn fork_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<CreateRepoForm>,
) -> Response {
    // Создание форка атомарно с проверкой источника/назначения и записью
    // метаданных относительно переноса, удаления и синхронизации зеркал.
    let _guard = mirror::MIRROR_LOCK.lock().await;
    let metadata = match ensure_read_access(&config, &owner, &repo, Some(&username)).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let admin = is_admin(&username).await;
    let name = form.name.trim();
    let raw_owner = form
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&username);
    let owners = fork_owner_choices(&username).await;

    let fail = |message: String, status: StatusCode| -> Response {
        let template = ForkFormTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(Some(&username)),
            is_admin: admin,
            owner: owner.clone(),
            repo: repo.clone(),
            is_private: metadata.visibility == Visibility::Private,
            owners: owners.clone(),
            name_value: name.to_string(),
            action_url: format!("/repo/{owner}/{repo}/fork"),
            cancel_url: format!("/repo/{owner}/{repo}"),
            error: Some(message),
        };
        (status, Html(template.render_or_500())).into_response()
    };

    if let Err(message) = validate_repo_name(name) {
        return fail(message.to_string(), StatusCode::BAD_REQUEST);
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let target_owner =
        match resolve_fork_destination(&config, &metadata_mgr, &username, admin, raw_owner, name)
            .await
        {
            Ok(owner) => owner,
            Err((message, status)) => return fail(message, status),
        };

    let fork_path = match crate::git::fork::fork_repository(
        &config.general.repos_base,
        &owner,
        &repo,
        &target_owner,
        name,
    ) {
        Ok(path) => path,
        Err(error) => {
            warn!("Failed to create fork {target_owner}/{name} from {owner}/{repo}: {error}");
            return fail(
                format!("Не удалось создать форк: {error}"),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    };
    let origin = ForkOrigin {
        owner: owner.clone(),
        repo: repo.clone(),
    };
    if let Err(error) = metadata_mgr
        .set_fork_metadata(&target_owner, name, metadata.visibility, &origin)
        .await
    {
        warn!("Failed to save fork metadata for {target_owner}/{name}: {error}");
        if let Err(cleanup_error) = std::fs::remove_dir_all(&fork_path) {
            warn!(
                "Failed to clean up {} after fork metadata error: {cleanup_error}",
                fork_path.display()
            );
        }
        if let Err(cleanup_error) = metadata_mgr.delete_metadata(&target_owner, name).await {
            warn!("Failed to clean up metadata for {target_owner}/{name}: {cleanup_error}");
        }
        return fail(
            "Не удалось сохранить метаданные форка".to_string(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    info!("Created fork {target_owner}/{name} from {owner}/{repo}");
    Redirect::to(&format!("/repo/{target_owner}/{name}")).into_response()
}

fn create_repo_directory(config: &Config, owner: &str, name: &str) -> Result<(), String> {
    validate_repo_name(name).map_err(str::to_string)?;
    let path = config.general.repos_base.join(owner).join(name);
    if let Err(e) = create_bare_repo(&path) {
        warn!("Failed to create repository {owner}/{name}: {e}");
        return Err(format!("Не удалось создать репозиторий: {e}"));
    }
    Ok(())
}

// -------------------- Организации --------------------

fn organization_routes() -> Router<Config> {
    Router::new()
        .route(
            "/organizations",
            get(organizations_page).post(organization_create_submit),
        )
        .route("/org/{name}", get(organization_page))
        .route("/org/{name}/repos", post(org_create_repo))
        .route("/org/{name}/settings", get(org_settings_page))
        .route("/org/{name}/settings/profile", post(org_update_profile))
        .route("/org/{name}/settings/members/add", post(org_add_member))
        .route(
            "/org/{name}/settings/members/role",
            post(org_set_member_role),
        )
        .route(
            "/org/{name}/settings/members/remove",
            post(org_remove_member),
        )
        .route(
            "/org/{name}/settings/transfer",
            post(org_transfer_ownership),
        )
        .route("/org/{name}/settings/delete", post(org_delete))
}

async fn load_all_organizations() -> Vec<Organization> {
    OrganizationManager::new(crate::db::get())
        .list_all()
        .await
        .unwrap_or_else(|e| {
            warn!("Failed to list organizations: {e}");
            Vec::new()
        })
}

#[derive(Deserialize, Default)]
struct OrgQuery {
    msg: Option<String>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct OrgForm {
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    avatar_url: String,
}

#[derive(Deserialize)]
struct OrgProfileForm {
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    avatar_url: String,
}

#[derive(Deserialize)]
struct OrgMemberForm {
    username: String,
    role: String,
}

#[derive(Deserialize)]
struct OrgRemoveMemberForm {
    username: String,
}

#[derive(Deserialize)]
struct OrgTransferForm {
    new_owner: String,
}

#[derive(Deserialize)]
struct OrgDeleteForm {
    confirm: String,
}

#[derive(Deserialize)]
struct OrgRepoForm {
    name: String,
}

fn org_page_redirect(name: &str, msg: Option<&str>, err: Option<&str>) -> Response {
    let mut url = format!("/org/{name}");
    if let Some(msg) = msg {
        url.push_str("?msg=");
        url.push_str(&utf8_percent_encode(msg, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

fn org_settings_redirect(name: &str, msg: Option<&str>, err: Option<&str>) -> Response {
    let mut url = format!("/org/{name}/settings");
    if let Some(msg) = msg {
        url.push_str("?msg=");
        url.push_str(&utf8_percent_encode(msg, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

fn organizations_redirect(msg: Option<&str>, err: Option<&str>) -> Response {
    let mut url = String::from("/organizations");
    if let Some(msg) = msg {
        url.push_str("?msg=");
        url.push_str(&utf8_percent_encode(msg, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

async fn render_organizations_page(
    config: &Config,
    username: Option<&str>,
    message: Option<String>,
    error: Option<String>,
    status: StatusCode,
) -> Response {
    let db = crate::db::get();
    let all = scan_repos(&config.general.repos_base);
    let organizations = match OrganizationManager::new(db).list_all().await {
        Ok(organizations) => organizations,
        Err(e) => {
            warn!("Failed to list organizations: {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организации",
            );
        }
    };
    let cards = organizations
        .iter()
        .map(|organization| organization_card(organization, &all, username))
        .collect();
    let admin = match username {
        Some(user) => is_admin(user).await,
        None => false,
    };
    (
        status,
        Html(
            OrganizationsTemplate {
                user: username.map(ToOwned::to_owned),
                avatar_initial: avatar_initial(username),
                is_admin: admin,
                organizations: cards,
                message,
                error,
            }
            .render_or_500(),
        ),
    )
        .into_response()
}

async fn organizations_page(
    user: Option<AuthUser>,
    State(config): State<Config>,
    Query(query): Query<OrgQuery>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    render_organizations_page(
        &config,
        username.as_deref(),
        query.msg.filter(|message| !message.is_empty()),
        query.err.filter(|error| !error.is_empty()),
        StatusCode::OK,
    )
    .await
}

async fn organization_create_submit(
    AuthUser(username): AuthUser,
    State(config): State<Config>,
    Form(form): Form<OrgForm>,
) -> Response {
    let name = match validate_organization_name(&form.name) {
        Ok(name) => name,
        Err(message) => {
            return render_organizations_page(
                &config,
                Some(&username),
                None,
                Some(message.to_string()),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    };
    let display_name = match validate_display_name(&form.display_name, &name) {
        Ok(display_name) => display_name,
        Err(message) => {
            return render_organizations_page(
                &config,
                Some(&username),
                None,
                Some(message.to_string()),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    };
    let description = match validate_description(&form.description) {
        Ok(description) => description,
        Err(message) => {
            return render_organizations_page(
                &config,
                Some(&username),
                None,
                Some(message.to_string()),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    };
    let avatar_url = match validate_avatar_url(&form.avatar_url) {
        Ok(avatar_url) => avatar_url,
        Err(message) => {
            return render_organizations_page(
                &config,
                Some(&username),
                None,
                Some(message),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    };

    let manager = OrganizationManager::new(crate::db::get());
    match manager
        .create(
            &name,
            &display_name,
            &description,
            avatar_url.as_deref(),
            &username,
            now_unix(),
        )
        .await
    {
        Ok(_) => org_page_redirect(&name, Some("Организация создана"), None),
        Err(e) => {
            warn!("Failed to create organization '{name}': {e}");
            render_organizations_page(
                &config,
                Some(&username),
                None,
                Some(e.to_string()),
                StatusCode::BAD_REQUEST,
            )
            .await
        }
    }
}

async fn render_organization_page(
    config: &Config,
    authority: &str,
    organization: &Organization,
    username: Option<&str>,
    message: Option<String>,
    error: Option<String>,
) -> Response {
    let db = crate::db::get();
    let admin = match username {
        Some(user) => is_admin(user).await,
        None => false,
    };
    let role = username.and_then(|user| organization.role_of(user));
    let can_manage = username.is_some_and(|user| organization.can_manage(user, admin));
    let can_create_repo = admin || username.is_some_and(|user| organization.is_member(user));
    let now_ts = now_unix();
    let metadata_mgr = RepositoryMetadataManager::new(db);
    let all = scan_repos(&config.general.repos_base);
    let mut repos = Vec::new();
    for info in all.iter().filter(|info| info.owner == organization.name) {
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
        if !metadata_mgr
            .metadata_access_allowed(&metadata, &info.owner, username)
            .await
        {
            continue;
        }
        let ssh_user = username.unwrap_or("public");
        let access_label = dashboard_access_label(username, admin, &info.owner, role);
        repos.push(build_repo_entry(
            info,
            &metadata,
            &access_label,
            ssh_user,
            config,
            authority,
            now_ts,
        ));
    }
    repos.sort_by(|a, b| {
        b.updated_ts
            .cmp(&a.updated_ts)
            .then_with(|| a.path.cmp(&b.path))
    });
    let members = organization
        .members
        .iter()
        .map(|member| OrganizationMemberView {
            username: member.username.clone(),
            role: member.role.as_str().to_string(),
            role_label: member.role.label().to_string(),
        })
        .collect();
    Html(
        OrganizationTemplate {
            user: username.map(ToOwned::to_owned),
            avatar_initial: avatar_initial(username),
            is_admin: admin,
            name: organization.name.clone(),
            display_name: organization.display_name.clone(),
            description: organization.description.clone(),
            avatar_url: organization.avatar_url.clone(),
            org_initial: org_initial(&organization.display_name),
            role_label: role.map(|role| role.label().to_string()),
            can_manage,
            can_create_repo,
            repos,
            members,
            settings_url: format!("/org/{}/settings", organization.name),
            message,
            error,
        }
        .render_or_500(),
    )
    .into_response()
}

async fn organization_page(
    user: Option<AuthUser>,
    AxumPath(name): AxumPath<String>,
    State(config): State<Config>,
    headers: HeaderMap,
    Query(query): Query<OrgQuery>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let key = name.trim().to_ascii_lowercase();
    let manager = OrganizationManager::new(crate::db::get());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let authority = request_authority(&headers, &config);
    render_organization_page(
        &config,
        &authority,
        &organization,
        username.as_deref(),
        query.msg.filter(|message| !message.is_empty()),
        query.err.filter(|error| !error.is_empty()),
    )
    .await
}

async fn org_create_repo(
    AuthUser(username): AuthUser,
    AxumPath(name): AxumPath<String>,
    State(config): State<Config>,
    Form(form): Form<OrgRepoForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let manager = OrganizationManager::new(crate::db::get());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&username).await;
    if !organization.is_member(&username) && !admin {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You are not a member of this organization",
        );
    }
    let repo = form.name.trim();
    if let Err(message) = validate_repo_name(repo) {
        return org_page_redirect(&organization.name, None, Some(message));
    }
    if let Err(message) = create_repo_directory(&config, &organization.name, repo) {
        return org_page_redirect(&organization.name, None, Some(&message));
    }
    Redirect::to(&format!("/repo/{}/{repo}", organization.name)).into_response()
}

async fn org_settings_page(
    AuthUser(username): AuthUser,
    AxumPath(name): AxumPath<String>,
    State(config): State<Config>,
    Query(query): Query<OrgQuery>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let db = crate::db::get();
    let manager = OrganizationManager::new(db.clone());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&username).await;
    if !organization.can_manage(&username, admin) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You cannot manage this organization",
        );
    }
    let users = User::list_all(&db).await.unwrap_or_else(|e| {
        warn!("Failed to list users: {e}");
        Vec::new()
    });
    let members: Vec<OrganizationSettingsMemberView> = organization
        .members
        .iter()
        .map(|member| OrganizationSettingsMemberView {
            username: member.username.clone(),
            role: member.role.as_str().to_string(),
            role_label: member.role.label().to_string(),
            is_self: member.username == username,
        })
        .collect();
    let available_users: Vec<String> = users
        .iter()
        .map(|user| user.username.clone())
        .filter(|user| user != "public" && organization.role_of(user).is_none())
        .collect();
    let transfer_users: Vec<String> = users
        .iter()
        .map(|user| user.username.clone())
        .filter(|user| user != "public" && user != &organization.owner)
        .collect();
    let repo_count = scan_repos(&config.general.repos_base)
        .iter()
        .filter(|repo| repo.owner == organization.name)
        .count();
    Html(
        OrganizationSettingsTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(Some(&username)),
            is_admin: admin,
            name: organization.name.clone(),
            display_name: organization.display_name.clone(),
            description: organization.description.clone(),
            avatar_url: organization.avatar_url.clone(),
            org_initial: org_initial(&organization.display_name),
            members,
            available_users,
            transfer_users,
            can_delete: organization.can_delete(&username, admin),
            can_transfer: organization.can_delete(&username, admin),
            repo_count,
            message: query.msg.filter(|message| !message.is_empty()),
            error: query.err.filter(|error| !error.is_empty()),
        }
        .render_or_500(),
    )
    .into_response()
}

async fn org_update_profile(
    AuthUser(username): AuthUser,
    AxumPath(name): AxumPath<String>,
    Form(form): Form<OrgProfileForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let db = crate::db::get();
    let manager = OrganizationManager::new(db.clone());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&username).await;
    if !organization.can_manage(&username, admin) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You cannot manage this organization",
        );
    }
    let display_name = match validate_display_name(&form.display_name, &organization.name) {
        Ok(display_name) => display_name,
        Err(message) => {
            return org_settings_redirect(&organization.name, None, Some(message));
        }
    };
    let description = match validate_description(&form.description) {
        Ok(description) => description,
        Err(message) => {
            return org_settings_redirect(&organization.name, None, Some(message));
        }
    };
    let avatar_url = match validate_avatar_url(&form.avatar_url) {
        Ok(avatar_url) => avatar_url,
        Err(message) => {
            return org_settings_redirect(&organization.name, None, Some(&message));
        }
    };
    match manager
        .update_profile(
            &organization.name,
            &display_name,
            &description,
            avatar_url.as_deref(),
            now_unix(),
        )
        .await
    {
        Ok(()) => org_settings_redirect(&organization.name, Some("Профиль обновлён"), None),
        Err(e) => {
            warn!("Failed to update organization '{}': {e}", organization.name);
            org_settings_redirect(
                &organization.name,
                None,
                Some("Не удалось обновить профиль организации"),
            )
        }
    }
}

async fn org_add_member(
    AuthUser(actor): AuthUser,
    AxumPath(name): AxumPath<String>,
    Form(form): Form<OrgMemberForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let db = crate::db::get();
    let manager = OrganizationManager::new(db.clone());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&actor).await;
    let Some(role) = OrgRole::parse(&form.role) else {
        return org_settings_redirect(&organization.name, None, Some("Неизвестная роль"));
    };
    let target = form.username.trim();
    if let Err(message) = validate_username(target) {
        return org_settings_redirect(&organization.name, None, Some(message));
    }
    if !organization.can_add_member(&actor, admin, role) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You cannot add members with this role",
        );
    }
    match User::load(&db, target).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return org_settings_redirect(&organization.name, None, Some("Пользователь не найден"));
        }
        Err(e) => {
            warn!("Failed to load user '{target}': {e}");
            return org_settings_redirect(
                &organization.name,
                None,
                Some("Не удалось проверить пользователя"),
            );
        }
    }
    match manager
        .add_member(&organization.name, target, role, now_unix())
        .await
    {
        Ok(()) => org_settings_redirect(&organization.name, Some("Участник добавлен"), None),
        Err(e) => {
            warn!(
                "Failed to add member '{target}' to '{}': {e}",
                organization.name
            );
            org_settings_redirect(&organization.name, None, Some(&e.to_string()))
        }
    }
}

async fn org_set_member_role(
    AuthUser(actor): AuthUser,
    AxumPath(name): AxumPath<String>,
    Form(form): Form<OrgMemberForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let manager = OrganizationManager::new(crate::db::get());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&actor).await;
    let Some(new_role) = OrgRole::parse(&form.role) else {
        return org_settings_redirect(&organization.name, None, Some("Неизвестная роль"));
    };
    let target = form.username.trim();
    let Some(target_role) = organization.role_of(target) else {
        return org_settings_redirect(&organization.name, None, Some("Участник не найден"));
    };
    if !organization.can_change_member_role(&actor, admin, target_role, new_role) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You cannot change this member's role",
        );
    }
    match manager
        .set_member_role(&organization.name, target, new_role, now_unix())
        .await
    {
        Ok(()) => org_settings_redirect(&organization.name, Some("Роль обновлена"), None),
        Err(e) => {
            warn!(
                "Failed to change role of '{target}' in '{}': {e}",
                organization.name
            );
            org_settings_redirect(&organization.name, None, Some(&e.to_string()))
        }
    }
}

async fn org_remove_member(
    AuthUser(actor): AuthUser,
    AxumPath(name): AxumPath<String>,
    Form(form): Form<OrgRemoveMemberForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let manager = OrganizationManager::new(crate::db::get());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&actor).await;
    let target = form.username.trim();
    let Some(target_role) = organization.role_of(target) else {
        return org_settings_redirect(&organization.name, None, Some("Участник не найден"));
    };
    if !organization.can_remove_member(&actor, admin, target_role) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You cannot remove this member",
        );
    }
    match manager
        .remove_member(&organization.name, target, now_unix())
        .await
    {
        Ok(()) => org_settings_redirect(&organization.name, Some("Участник удалён"), None),
        Err(e) => {
            warn!(
                "Failed to remove member '{target}' from '{}': {e}",
                organization.name
            );
            org_settings_redirect(&organization.name, None, Some(&e.to_string()))
        }
    }
}

async fn org_transfer_ownership(
    AuthUser(actor): AuthUser,
    AxumPath(name): AxumPath<String>,
    Form(form): Form<OrgTransferForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let db = crate::db::get();
    let manager = OrganizationManager::new(db.clone());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&actor).await;
    if !organization.can_delete(&actor, admin) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "Only the organization owner can transfer it",
        );
    }
    let new_owner = form.new_owner.trim();
    if let Err(message) = validate_username(new_owner) {
        return org_settings_redirect(&organization.name, None, Some(message));
    }
    if new_owner == organization.owner {
        return org_settings_redirect(
            &organization.name,
            None,
            Some("Пользователь уже является владельцем организации"),
        );
    }
    match User::load(&db, new_owner).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return org_settings_redirect(&organization.name, None, Some("Пользователь не найден"));
        }
        Err(e) => {
            warn!("Failed to load transfer target user '{new_owner}': {e}");
            return org_settings_redirect(
                &organization.name,
                None,
                Some("Не удалось проверить пользователя"),
            );
        }
    }
    match manager
        .transfer_ownership(&organization.name, new_owner, now_unix())
        .await
    {
        Ok(()) => org_settings_redirect(
            &organization.name,
            Some("Организация передана новому владельцу"),
            None,
        ),
        Err(e) => {
            warn!(
                "Failed to transfer organization '{}' to '{new_owner}': {e}",
                organization.name
            );
            org_settings_redirect(
                &organization.name,
                None,
                Some("Не удалось передать организацию"),
            )
        }
    }
}

async fn org_delete(
    AuthUser(actor): AuthUser,
    AxumPath(name): AxumPath<String>,
    State(config): State<Config>,
    Form(form): Form<OrgDeleteForm>,
) -> Response {
    let key = name.trim().to_ascii_lowercase();
    let manager = OrganizationManager::new(crate::db::get());
    let organization = match manager.load(&key).await {
        Ok(Some(organization)) => organization,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Организация не найдена",
                "Organization not found",
            );
        }
        Err(e) => {
            warn!("Failed to load organization '{key}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить организацию",
            );
        }
    };
    let admin = is_admin(&actor).await;
    if !organization.can_delete(&actor, admin) {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "Only the organization owner can delete it",
        );
    }
    if form.confirm.trim() != organization.name {
        return org_settings_redirect(
            &organization.name,
            None,
            Some("Для удаления введите имя организации"),
        );
    }
    let repo_count = scan_repos(&config.general.repos_base)
        .iter()
        .filter(|repo| repo.owner == organization.name)
        .count();
    if repo_count > 0 {
        return org_settings_redirect(
            &organization.name,
            None,
            Some("Нельзя удалить организацию, пока в ней есть репозитории"),
        );
    }
    match manager.delete(&organization.name).await {
        Ok(()) => organizations_redirect(
            Some(&format!("Организация {} удалена", organization.name)),
            None,
        ),
        Err(e) => {
            warn!("Failed to delete organization '{}': {e}", organization.name);
            org_settings_redirect(
                &organization.name,
                None,
                Some("Не удалось удалить организацию"),
            )
        }
    }
}

// -------------------- Просмотр репозитория --------------------

/// Символы, которые можно оставлять в сегменте пути без percent-encoding.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

const COMMITS_PER_PAGE: usize = 50;
const MAX_HISTORY_PAGE: usize = 10_000;

/// Допустимый идентификатор коммита: 7..=40 шестнадцатеричных цифр.
fn parse_commit_rev(rev: &str) -> Option<&str> {
    ((7..=40).contains(&rev.len()) && rev.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(rev)
}

#[derive(Deserialize, Default)]
struct BrowseQuery {
    branch: Option<String>,
}

#[derive(Deserialize, Default)]
struct CommitsQuery {
    page: Option<String>,
    branch: Option<String>,
}

fn clean_branch_query(branch: Option<&str>) -> Option<&str> {
    branch.map(str::trim).filter(|value| !value.is_empty())
}

struct CompareSelection {
    from: Option<String>,
    to: Option<String>,
    commits: Vec<String>,
}

fn decode_query_component(value: &str) -> String {
    let plus_decoded = value.replace('+', " ");
    percent_encoding::percent_decode_str(&plus_decoded)
        .decode_utf8_lossy()
        .into_owned()
}

fn parse_compare_selection(raw: Option<&str>) -> CompareSelection {
    let mut from = None;
    let mut to = None;
    let mut commits = Vec::new();
    if let Some(raw) = raw {
        for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = decode_query_component(key);
            let value = decode_query_component(value);
            match key.as_str() {
                "from" => from = Some(value),
                "to" => to = Some(value),
                "commit" => commits.push(value),
                _ => {}
            }
        }
    }
    CompareSelection { from, to, commits }
}

async fn repo_commits(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    Query(query): Query<CommitsQuery>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let page = query
        .page
        .as_deref()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, MAX_HISTORY_PAGE);
    let branch = clean_branch_query(query.branch.as_deref());
    let authority = request_authority(&headers, &config);
    render_repo_commits(
        &config,
        &authority,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        branch,
        page,
    )
    .await
}

async fn repo_view(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    Query(query): Query<BrowseQuery>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let branch = clean_branch_query(query.branch.as_deref());
    let authority = request_authority(&headers, &config);
    let ctx = WebContext {
        config: &config,
        authority: &authority,
    };
    render_repo_view(
        &ctx,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        Vec::new(),
        None,
        branch,
    )
    .await
}

async fn repo_commit_view(
    user: Option<AuthUser>,
    AxumPath((owner, repo, rev)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let Some(rev) = parse_commit_rev(&rev) else {
        return render_commit_not_found();
    };
    let authority = request_authority(&headers, &config);
    let ctx = WebContext {
        config: &config,
        authority: &authority,
    };
    render_repo_view(
        &ctx,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        Vec::new(),
        Some(rev),
        None,
    )
    .await
}

async fn repo_commit_diff(
    user: Option<AuthUser>,
    AxumPath((owner, repo, rev)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let Some(rev) = parse_commit_rev(&rev) else {
        return render_commit_not_found();
    };
    render_commit_diff(&config, &owner, &repo, user.map(|AuthUser(name)| name), rev).await
}

async fn repo_compare(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    RawQuery(raw_query): RawQuery,
    State(config): State<Config>,
) -> Response {
    render_repo_compare(
        &config,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        raw_query.as_deref(),
    )
    .await
}

async fn repo_tree(
    user: Option<AuthUser>,
    AxumPath((owner, repo, path)): AxumPath<(String, String, String)>,
    Query(query): Query<BrowseQuery>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let Some(components) = parse_tree_path(&path) else {
        return render_path_not_found();
    };
    let branch = clean_branch_query(query.branch.as_deref());
    let authority = request_authority(&headers, &config);
    let ctx = WebContext {
        config: &config,
        authority: &authority,
    };
    render_repo_view(
        &ctx,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        components,
        None,
        branch,
    )
    .await
}

async fn repo_commit_tree(
    user: Option<AuthUser>,
    AxumPath((owner, repo, rev, path)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let Some(rev) = parse_commit_rev(&rev) else {
        return render_commit_not_found();
    };
    let Some(components) = parse_tree_path(&path) else {
        return render_path_not_found();
    };
    let authority = request_authority(&headers, &config);
    let ctx = WebContext {
        config: &config,
        authority: &authority,
    };
    render_repo_view(
        &ctx,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        components,
        Some(rev),
        None,
    )
    .await
}

async fn repo_blob(
    user: Option<AuthUser>,
    AxumPath((owner, repo, path)): AxumPath<(String, String, String)>,
    Query(query): Query<BrowseQuery>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let Some(components) = parse_tree_path(&path) else {
        return render_path_not_found();
    };
    let branch = clean_branch_query(query.branch.as_deref());
    let authority = request_authority(&headers, &config);
    let ctx = WebContext {
        config: &config,
        authority: &authority,
    };
    render_repo_blob(
        &ctx,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        components,
        None,
        branch,
    )
    .await
}

async fn repo_commit_blob(
    user: Option<AuthUser>,
    AxumPath((owner, repo, rev, path)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
    headers: HeaderMap,
) -> Response {
    let Some(rev) = parse_commit_rev(&rev) else {
        return render_commit_not_found();
    };
    let Some(components) = parse_tree_path(&path) else {
        return render_path_not_found();
    };
    let authority = request_authority(&headers, &config);
    let ctx = WebContext {
        config: &config,
        authority: &authority,
    };
    render_repo_blob(
        &ctx,
        &owner,
        &repo,
        user.map(|AuthUser(name)| name),
        components,
        Some(rev),
        None,
    )
    .await
}

fn build_file_entries(
    entries: &[TreeEntry],
    owner: &str,
    repo: &str,
    components: &[String],
    rev: Option<&str>,
    branch: Option<&str>,
) -> Vec<FileEntryView> {
    entries
        .iter()
        .map(|entry| {
            let mut entry_components = components.to_vec();
            entry_components.push(entry.name.clone());
            let url = if entry.is_dir {
                tree_url_at(owner, repo, rev, branch, &entry_components)
            } else if entry.is_submodule {
                String::new()
            } else {
                blob_url_at(owner, repo, rev, branch, &entry_components)
            };
            FileEntryView {
                name: entry.name.clone(),
                url,
                is_dir: entry.is_dir,
                is_submodule: entry.is_submodule,
                size_label: entry.size.map_or_else(String::new, format_size),
            }
        })
        .collect()
}

/// Общие поля навигации по коммитам для страниц файлов.
struct CommitNavigation {
    at_commit: bool,
    link_rev: Option<String>,
    head_commit_url: String,
    head_short_id: Option<String>,
    head_summary: Option<String>,
}

fn commit_diff_url_for(
    owner: &str,
    repo: &str,
    at_commit: bool,
    link_rev: Option<&str>,
) -> Option<String> {
    if at_commit {
        link_rev.map(|id| format!("/repo/{owner}/{repo}/commit/{id}/diff"))
    } else {
        None
    }
}

fn commit_navigation(
    owner: &str,
    repo: &str,
    head: Option<&HeadInfo>,
    rev: Option<&str>,
) -> CommitNavigation {
    let at_commit = rev.is_some();
    let link_rev = if at_commit {
        head.map(|head| head.full_id.clone())
    } else {
        None
    };
    let head_commit_url = head.map_or_else(String::new, |head| {
        format!("/repo/{owner}/{repo}/commit/{}", head.full_id)
    });
    CommitNavigation {
        at_commit,
        link_rev,
        head_commit_url,
        head_short_id: head.map(|head| head.short_id.clone()),
        head_summary: head.map(|head| head.summary.clone()),
    }
}

#[allow(clippy::struct_excessive_bools)]
struct RepoPageChrome {
    is_owner: bool,
    admin: bool,
    is_private: bool,
    issues_enabled: bool,
    ssh_user: String,
    default_branch: Option<String>,
}

async fn load_page_chrome(
    owner: &str,
    repo_path: &std::path::Path,
    username: Option<&str>,
    metadata: &RepositoryMetadata,
) -> RepoPageChrome {
    let db = crate::db::get();
    let is_owner = match username {
        Some(user) => is_owner_manager(&db, owner, user).await,
        None => false,
    };
    let admin = match username {
        Some(user) => is_admin(user).await,
        None => false,
    };
    let is_private = metadata.visibility == Visibility::Private;
    let ssh_user = username.unwrap_or("public");
    RepoPageChrome {
        is_owner,
        admin,
        is_private,
        issues_enabled: metadata.issues_enabled,
        ssh_user: ssh_user.to_string(),
        default_branch: crate::git::default_branch::name(repo_path),
    }
}

fn browse_target<'a>(rev: Option<&'a str>, branch: Option<&'a str>) -> BrowseRef<'a> {
    rev.map(BrowseRef::Commit)
        .or_else(|| branch.map(BrowseRef::Branch))
        .unwrap_or(BrowseRef::Default)
}

fn explicit_branch<'a>(current: Option<&'a str>, default_branch: Option<&str>) -> Option<&'a str> {
    current.filter(|branch| default_branch != Some(*branch))
}

fn history_branch_url(owner: &str, repo: &str, branch: Option<&str>) -> String {
    branch_url(format!("/repo/{owner}/{repo}/commits"), branch)
}

fn branch_options_for(
    at_commit: bool,
    baseline_url: &str,
    branches: &[String],
    current: Option<&str>,
    default_branch: Option<&str>,
) -> Vec<BranchOptionView> {
    if at_commit {
        Vec::new()
    } else {
        build_branch_options(baseline_url, branches, current, default_branch)
    }
}

fn bracket_ipv6_host(host: &str) -> String {
    if host.starts_with('[') || !host.contains(':') {
        host.to_string()
    } else {
        format!("[{host}]")
    }
}

fn host_without_port(authority: &str) -> String {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        return rest
            .find(']')
            .map_or_else(|| format!("[{rest}]"), |end| format!("[{}]", &rest[..end]));
    }
    if authority.matches(':').count() > 1 {
        return format!("[{authority}]");
    }
    authority.rsplit_once(':').map_or_else(
        || authority.to_string(),
        |(host, port)| {
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
                host.to_string()
            } else {
                authority.to_string()
            }
        },
    )
}

fn request_authority(headers: &HeaderMap, config: &Config) -> String {
    if let Some(value) = headers
        .get("x-forwarded-host")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return value.to_string();
    }
    if let Some(value) = headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return value.to_string();
    }
    let host = match config.http.host.trim() {
        "" | "::" | "[::]" | "0.0.0.0" | "*" => "localhost",
        host => host,
    };
    format!("{}:{}", bracket_ipv6_host(host), config.http.port)
}

struct WebContext<'a> {
    config: &'a Config,
    authority: &'a str,
}

fn clone_urls(
    config: &Config,
    authority: &str,
    owner: &str,
    repo: &str,
    ssh_user: &str,
) -> (String, String) {
    let path = format!("{owner}/{repo}");
    let ssh_host = host_without_port(authority);
    (
        format!("http://{authority}/{path}"),
        format!("ssh://{ssh_user}@{ssh_host}:{}/{path}", config.ssh.port),
    )
}

/// Публичные адреса клонирования: HTTP без имени пользователя и SSH как
/// анонимный пользователь `public` (подходит только для чтения публичных
/// репозиториев).
fn public_clone_urls(
    config: &Config,
    authority: &str,
    owner: &str,
    repo: &str,
) -> (String, String) {
    clone_urls(config, authority, owner, repo, "public")
}

fn blob_display(content: BlobContent, size_label: &str) -> (Option<String>, String) {
    match content {
        BlobContent::Text(content) => (Some(content), String::new()),
        BlobContent::Binary => (
            None,
            format!("Бинарный файл ({size_label}), содержимое не отображается."),
        ),
        BlobContent::TooLarge => (
            None,
            format!("Файл слишком большой для просмотра ({size_label})."),
        ),
    }
}

#[allow(clippy::too_many_lines)]
async fn load_fork_links(
    config: &Config,
    owner: &str,
    repo: &str,
    fork_of: Option<&ForkOrigin>,
    username: Option<&str>,
) -> (Option<ForkLinkView>, Vec<ForkLinkView>) {
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let origin = if let Some(origin) = fork_of
        && repo_exists(config, &origin.owner, &origin.repo)
    {
        match metadata_mgr.get_metadata(&origin.owner, &origin.repo).await {
            Ok(metadata)
                if metadata_mgr
                    .metadata_access_allowed(&metadata, &origin.owner, username)
                    .await =>
            {
                Some(ForkLinkView {
                    path: format!("{}/{}", origin.owner, origin.repo),
                    url: format!("/repo/{}/{}", origin.owner, origin.repo),
                })
            }
            Ok(_) => None,
            Err(error) => {
                warn!(
                    "Failed to load metadata for upstream {}/{}: {error}",
                    origin.owner, origin.repo
                );
                None
            }
        }
    } else {
        None
    };
    let candidates = match metadata_mgr.list_forks(owner, repo).await {
        Ok(candidates) => candidates,
        Err(error) => {
            warn!("Failed to list forks for {owner}/{repo}: {error}");
            Vec::new()
        }
    };
    let mut forks = Vec::new();
    for (fork_owner, fork_repo) in candidates {
        if !repo_exists(config, &fork_owner, &fork_repo) {
            continue;
        }
        let metadata = match metadata_mgr.get_metadata(&fork_owner, &fork_repo).await {
            Ok(metadata) => metadata,
            Err(error) => {
                warn!("Failed to load metadata for fork {fork_owner}/{fork_repo}: {error}");
                continue;
            }
        };
        if metadata_mgr
            .metadata_access_allowed(&metadata, &fork_owner, username)
            .await
        {
            forks.push(ForkLinkView {
                path: format!("{fork_owner}/{fork_repo}"),
                url: format!("/repo/{fork_owner}/{fork_repo}"),
            });
        }
    }
    (origin, forks)
}

fn load_repo_tree_view(
    repo_path: &std::path::Path,
    owner: &str,
    repo: &str,
    components: &[String],
    rev: Option<&str>,
    branch: Option<&str>,
) -> Result<TreeView, Response> {
    match tree_view_at(repo_path, browse_target(rev, branch), components) {
        Ok(view) => Ok(view),
        Err(TreeError::CommitNotFound) => Err(render_commit_not_found()),
        Err(TreeError::BranchNotFound) => Err(render_branch_not_found()),
        Err(TreeError::NoHead | TreeError::NotFound | TreeError::NotFile) => {
            Err(render_path_not_found())
        }
        Err(TreeError::NotDirectory) => Err(render_error_page(
            StatusCode::NOT_FOUND,
            "Каталог не найден",
            "Path is not a directory",
        )),
        Err(TreeError::Other(error)) => {
            warn!("Failed to read tree for {owner}/{repo}: {error}");
            Err(render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось прочитать репозиторий",
            ))
        }
    }
}

async fn load_repo_fork_section(
    config: &Config,
    owner: &str,
    repo: &str,
    metadata: &RepositoryMetadata,
    username: Option<&str>,
) -> (Option<ForkLinkView>, Vec<ForkLinkView>, Option<String>) {
    let (forked_from, forks) =
        load_fork_links(config, owner, repo, metadata.fork_of.as_ref(), username).await;
    let upstream_pull_url = username.filter(|_| forked_from.is_some()).and_then(|_| {
        metadata.fork_of.as_ref().map(|origin| {
            format!(
                "/repo/{}/{}/pulls/new?from={owner}/{repo}",
                origin.owner, origin.repo
            )
        })
    });
    (forked_from, forks, upstream_pull_url)
}

async fn render_repo_view(
    ctx: &WebContext<'_>,
    owner: &str,
    repo: &str,
    username: Option<String>,
    components: Vec<String>,
    rev: Option<&str>,
    branch: Option<&str>,
) -> Response {
    let config = ctx.config;
    let authority = ctx.authority;
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let (forked_from, forks, upstream_pull_url) =
        load_repo_fork_section(config, owner, repo, &metadata, username.as_deref()).await;

    let repo_path = config.general.repos_base.join(owner).join(repo);
    let view = match load_repo_tree_view(&repo_path, owner, repo, &components, rev, branch) {
        Ok(view) => view,
        Err(response) => return response,
    };

    let RepoPageChrome {
        is_owner,
        admin,
        is_private,
        ssh_user,
        default_branch,
        ..
    } = load_page_chrome(owner, &repo_path, username.as_deref(), &metadata).await;
    let current_branch = view.branch.clone();
    let CommitNavigation {
        at_commit,
        link_rev,
        head_commit_url,
        head_short_id,
        head_summary,
    } = commit_navigation(owner, repo, view.head.as_ref(), rev);
    let link_rev = link_rev.as_deref();
    let link_branch = explicit_branch(current_branch.as_deref(), default_branch.as_deref());
    let breadcrumbs = build_breadcrumbs(owner, repo, link_rev, link_branch, &components);
    let parent_url = components
        .split_last()
        .map(|(_, parents)| tree_url_at(owner, repo, link_rev, link_branch, parents));
    let entries = build_file_entries(
        &view.entries,
        owner,
        repo,
        &components,
        link_rev,
        link_branch,
    );
    let history_url = history_branch_url(owner, repo, link_branch);
    let baseline_branch_url = tree_url_at(owner, repo, None, None, &components);
    let branches = branch_options_for(
        at_commit,
        &baseline_branch_url,
        &view.branches,
        current_branch.as_deref(),
        default_branch.as_deref(),
    );
    let (http_url, ssh_url) = clone_urls(config, authority, owner, repo, &ssh_user);
    let (public_http_url, public_ssh_url) = public_clone_urls(config, authority, owner, repo);

    Html(
        RepoViewTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: admin,
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            issues_enabled: metadata.issues_enabled,
            branch: current_branch,
            branches,
            head_short_id,
            head_summary,
            head_commit_url,
            history_url,
            commit_diff_url: commit_diff_url_for(owner, repo, at_commit, link_rev),
            at_commit,
            breadcrumbs,
            parent_url,
            entries,
            empty: view.head.is_none(),
            http_url,
            ssh_url,
            public_http_url,
            public_ssh_url,
            fork_url: format!("/repo/{owner}/{repo}/fork"),
            upstream_pull_url,
            forked_from,
            forks,
        }
        .render_or_500(),
    )
    .into_response()
}

async fn render_repo_blob(
    ctx: &WebContext<'_>,
    owner: &str,
    repo: &str,
    username: Option<String>,
    components: Vec<String>,
    rev: Option<&str>,
    branch: Option<&str>,
) -> Response {
    let config = ctx.config;
    let authority = ctx.authority;
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };

    let repo_path = config.general.repos_base.join(owner).join(repo);
    let view = match blob_view_at(&repo_path, browse_target(rev, branch), &components) {
        Ok(view) => view,
        Err(TreeError::CommitNotFound) => return render_commit_not_found(),
        Err(TreeError::BranchNotFound) => return render_branch_not_found(),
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
    let CommitNavigation {
        at_commit,
        link_rev,
        head_commit_url,
        head_short_id,
        head_summary,
    } = commit_navigation(owner, repo, view.head.as_ref(), rev);
    let commit_diff_url = commit_diff_url_for(owner, repo, at_commit, link_rev.as_deref());
    let link_rev = link_rev.as_deref();
    let RepoPageChrome {
        is_owner,
        admin,
        is_private,
        issues_enabled,
        ssh_user,
        default_branch,
    } = load_page_chrome(owner, &repo_path, username.as_deref(), &metadata).await;
    let current_branch = view.branch.clone();
    let link_branch = explicit_branch(current_branch.as_deref(), default_branch.as_deref());
    let parents = &components[..components.len() - 1];
    let mut breadcrumbs = build_breadcrumbs(owner, repo, link_rev, link_branch, parents);
    breadcrumbs.push(Breadcrumb {
        name: file_name.clone(),
        url: String::new(),
    });

    let size_label = format_size(view.size);
    let is_symlink = view.is_symlink;
    let (content, notice) = blob_display(view.content, &size_label);
    let history_url = history_branch_url(owner, repo, link_branch);
    let baseline_branch_url = blob_url_at(owner, repo, None, None, &components);
    let branches = branch_options_for(
        at_commit,
        &baseline_branch_url,
        &view.branches,
        current_branch.as_deref(),
        default_branch.as_deref(),
    );
    let (http_url, ssh_url) = clone_urls(config, authority, owner, repo, &ssh_user);

    Html(
        BlobTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: admin,
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            issues_enabled,
            branch: current_branch,
            branches,
            head_short_id,
            head_summary,
            head_commit_url,
            history_url,
            commit_diff_url,
            at_commit,
            breadcrumbs,
            file_name,
            size_label,
            content,
            notice,
            is_symlink,
            http_url,
            ssh_url,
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

fn branch_url(mut url: String, branch: Option<&str>) -> String {
    if let Some(branch) = branch {
        let separator = if url.contains('?') { '&' } else { '?' };
        url.push(separator);
        url.push_str("branch=");
        url.push_str(&utf8_percent_encode(branch, NON_ALPHANUMERIC).to_string());
    }
    url
}

fn build_branch_options(
    baseline_url: &str,
    branches: &[String],
    current: Option<&str>,
    default_branch: Option<&str>,
) -> Vec<BranchOptionView> {
    branches
        .iter()
        .map(|branch| {
            let query_branch = (Some(branch.as_str()) != default_branch).then_some(branch.as_str());
            BranchOptionView {
                name: branch.clone(),
                url: branch_url(baseline_url.to_string(), query_branch),
                is_current: current == Some(branch.as_str()),
            }
        })
        .collect()
}

fn tree_url_at(
    owner: &str,
    repo: &str,
    rev: Option<&str>,
    branch: Option<&str>,
    components: &[String],
) -> String {
    if let Some(rev) = rev {
        let base = format!("/repo/{owner}/{repo}/commit/{rev}");
        if components.is_empty() {
            return base;
        }
        return format!("{base}/tree/{}", encode_repo_path(components));
    }
    let url = if components.is_empty() {
        format!("/repo/{owner}/{repo}")
    } else {
        format!("/repo/{owner}/{repo}/tree/{}", encode_repo_path(components))
    };
    branch_url(url, branch)
}

fn blob_url_at(
    owner: &str,
    repo: &str,
    rev: Option<&str>,
    branch: Option<&str>,
    components: &[String],
) -> String {
    if let Some(rev) = rev {
        return format!(
            "/repo/{owner}/{repo}/commit/{rev}/blob/{}",
            encode_repo_path(components)
        );
    }
    branch_url(
        format!("/repo/{owner}/{repo}/blob/{}", encode_repo_path(components)),
        branch,
    )
}

fn build_breadcrumbs(
    owner: &str,
    repo: &str,
    rev: Option<&str>,
    branch: Option<&str>,
    components: &[String],
) -> Vec<Breadcrumb> {
    let mut breadcrumbs = Vec::with_capacity(components.len());
    let mut accumulated = Vec::with_capacity(components.len());
    for component in components {
        accumulated.push(component.clone());
        breadcrumbs.push(Breadcrumb {
            name: component.clone(),
            url: tree_url_at(owner, repo, rev, branch, &accumulated),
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

fn render_commit_not_found() -> Response {
    render_error_page(
        StatusCode::NOT_FOUND,
        "Коммит не найден",
        "Commit not found",
    )
}

fn render_branch_not_found() -> Response {
    render_error_page(
        StatusCode::NOT_FOUND,
        "Ветка не найдена",
        "Branch not found",
    )
}

fn commit_signature_view(status: SignatureStatus) -> CommitSignatureView {
    match status {
        SignatureStatus::Valid {
            owner,
            fingerprint,
            uid,
        } => {
            let detail = uid.map_or_else(
                || format!("{owner} · {fingerprint}"),
                |uid| format!("{owner} · {uid} · {fingerprint}"),
            );
            CommitSignatureView {
                is_valid: true,
                is_unknown: false,
                is_known_untrusted: false,
                is_pending: false,
                label: "подпись верна".to_string(),
                detail,
            }
        }
        SignatureStatus::KnownUntrusted {
            fingerprint,
            uid,
            source,
        } => {
            let where_from = if source == "SSH-подпись" {
                "ключ из SSH-подписи".to_string()
            } else {
                format!("ключ найден на {source}")
            };
            let detail = uid.map_or_else(
                || format!("{where_from} · {fingerprint} · ключ не доверен платформе"),
                |uid| format!("{uid} · {fingerprint} · {where_from} · ключ не доверен платформе"),
            );
            CommitSignatureView {
                is_valid: false,
                is_unknown: false,
                is_known_untrusted: true,
                is_pending: false,
                label: "ключ известен, но не доверен платформе".to_string(),
                detail,
            }
        }
        SignatureStatus::Unknown { signer } => {
            let detail = signer.map_or_else(
                || {
                    "ключ подписи не найден среди GPG-ключей пользователей и на keyserver'ах"
                        .to_string()
                },
                |signer| {
                    format!(
                        "ключ {signer} не найден среди GPG-ключей пользователей и на keyserver'ах"
                    )
                },
            );
            CommitSignatureView {
                is_valid: false,
                is_unknown: true,
                is_known_untrusted: false,
                is_pending: false,
                label: "подпись неизвестна".to_string(),
                detail,
            }
        }
        SignatureStatus::Pending { signer } => {
            let detail = signer.map_or_else(
                || "ключ поставлен в очередь фоновой загрузки с keyserver'ов".to_string(),
                |signer| {
                    format!(
                        "ключ {signer} поставлен в очередь фоновой загрузки с keyserver'ов; обновите страницу позже"
                    )
                },
            );
            CommitSignatureView {
                is_valid: false,
                is_unknown: false,
                is_known_untrusted: false,
                is_pending: true,
                label: "ключ на очереди загрузки".to_string(),
                detail,
            }
        }
        SignatureStatus::Invalid { reason } => CommitSignatureView {
            is_valid: false,
            is_unknown: false,
            is_known_untrusted: false,
            is_pending: false,
            label: "подпись неверна".to_string(),
            detail: reason,
        },
    }
}

fn verified_signature_status(
    keyring: &KeyRing,
    signature: &CommitSignature,
    pending: &HashSet<SignerId>,
) -> SignatureStatus {
    let status = keyring.verify(signature);
    if matches!(status, SignatureStatus::Unknown { .. })
        && let Some(signer) = keyring.unresolved_signer(signature)
        && pending.contains(&signer)
    {
        return SignatureStatus::Pending {
            signer: signer.display(),
        };
    }
    status
}

fn commit_entry_view(
    owner: &str,
    repo: &str,
    commit: CommitSummary,
    keyring: &KeyRing,
    pending: &HashSet<SignerId>,
) -> CommitEntryView {
    let summary = if commit.summary.is_empty() {
        "(без сообщения)".to_string()
    } else {
        commit.summary
    };
    let signature = commit.signature.as_ref().map(|signature| {
        commit_signature_view(verified_signature_status(keyring, signature, pending))
    });
    let full_message = commit.message.contains('\n').then_some(commit.message);
    let id = commit.id;
    let url = format!("/repo/{owner}/{repo}/commit/{id}");
    let diff_url = format!("/repo/{owner}/{repo}/commit/{id}/diff");
    CommitEntryView {
        id,
        short_id: commit.short_id,
        summary,
        full_message,
        author: commit.author,
        date_label: commit.date_label,
        is_merge: commit.is_merge,
        url,
        diff_url,
        signature,
    }
}

async fn load_keyring(needs_verification: bool) -> KeyRing {
    if !needs_verification {
        return KeyRing::default();
    }
    match User::list_all(&crate::db::get()).await {
        Ok(users) => KeyRing::from_users(&users),
        Err(e) => {
            warn!("Failed to load GPG keys for commit signature verification: {e}");
            KeyRing::default()
        }
    }
}

const MAX_KEYSERVER_LOOKUPS_PER_PAGE: usize = 8;

fn unresolved_signers(
    keyring: &KeyRing,
    signatures: &[&CommitSignature],
) -> Vec<crate::gpg::SignerId> {
    let mut signers = Vec::new();
    for signature in signatures {
        let Some(signer) = keyring.unresolved_signer(signature) else {
            continue;
        };
        if !signers.contains(&signer) {
            signers.push(signer);
            if signers.len() >= MAX_KEYSERVER_LOOKUPS_PER_PAGE {
                break;
            }
        }
    }
    signers
}

/// Подтягивает ключи авторов подписей, которых нет среди сохранённых
/// GPG-ключей пользователей: ранее скачанные ключи загружаются из MongoDB,
/// а отсутствующие ставятся в фоновую очередь на keyserver'ы без ожидания
/// сетевого ответа. Возвращает отправителей, для которых загрузка ожидается.
async fn enrich_keyring_with_keyservers(
    config: &Config,
    keyring: &mut KeyRing,
    signatures: &[&CommitSignature],
) -> HashSet<SignerId> {
    let mut pending = HashSet::new();
    let signers = unresolved_signers(keyring, signatures);
    if signers.is_empty() {
        return pending;
    }

    match crate::gpg::load_saved_keys(&crate::db::get(), &signers).await {
        Ok(saved) => {
            for key in saved {
                if !keyring.add_saved_key(&key.armored, &key.source) {
                    warn!(
                        "Saved keyserver key from {} is invalid or already known",
                        key.source
                    );
                }
            }
        }
        Err(error) => warn!("Failed to load saved GPG keys from MongoDB: {error}"),
    }

    if config.gpg.keyservers.is_empty() {
        return pending;
    }
    for signer in unresolved_signers(keyring, signatures) {
        if crate::gpg::queue_key_lookup(
            config.gpg.keyservers.clone(),
            config.gpg.proxy.clone(),
            signer.clone(),
        ) {
            pending.insert(signer);
        }
    }
    pending
}

fn diff_hunks_view(hunks: Vec<crate::web::gui::diff::DiffHunk>) -> Vec<DiffHunkView> {
    hunks
        .into_iter()
        .map(|hunk| DiffHunkView {
            header: hunk.header,
            lines: hunk
                .lines
                .into_iter()
                .map(|line| DiffLineView {
                    kind_class: line.kind.class().to_string(),
                    sign: line.kind.sign().to_string(),
                    old_line: line
                        .old_line
                        .map_or_else(String::new, |number| number.to_string()),
                    new_line: line
                        .new_line
                        .map_or_else(String::new, |number| number.to_string()),
                    text: line.text,
                })
                .collect(),
        })
        .collect()
}

fn diff_summary_view(changes: crate::web::gui::diff::DiffChanges) -> DiffSummaryView {
    let files = changes
        .files
        .into_iter()
        .enumerate()
        .map(|(index, file)| FileDiffView {
            anchor: format!("diff-file-{index}"),
            path: file.path,
            old_path: file.old_path,
            kind_class: file.kind.class().to_string(),
            kind_label: file.kind.label().to_string(),
            additions: file.additions,
            deletions: file.deletions,
            has_stats: file.has_stats,
            hunks: diff_hunks_view(file.hunks),
            notice: file.notice,
        })
        .collect();
    DiffSummaryView {
        files,
        total_files: changes.total_files,
        additions: changes.additions,
        deletions: changes.deletions,
        truncated: changes.truncated,
    }
}

fn comment_edited_label(comment: &IssueComment, now_ts: i64) -> Option<String> {
    let (editor, edited_at) = if let Some(revision) = comment.revisions.last() {
        (revision.edited_by.as_str(), revision.edited_at)
    } else {
        (comment.edited_by.as_deref()?, comment.edited_at?)
    };
    Some(format!(
        "изменён {} · {}",
        editor,
        format_time_label(edited_at, now_ts)
    ))
}

fn comment_revision_views_from(
    body: &str,
    revisions: &[(&str, &str, i64)],
    now_ts: i64,
) -> Vec<IssueCommentRevisionView> {
    let mut views = Vec::with_capacity(revisions.len());
    for (index, &(old_body, editor, edited_at)) in revisions.iter().enumerate() {
        let new_body = revisions
            .get(index + 1)
            .map_or(body, |&(next_body, _, _)| next_body);
        let diff = crate::web::gui::diff::text_diff_lines(old_body, new_body);
        views.push(IssueCommentRevisionView {
            number: index + 1,
            edited_by: editor.to_string(),
            edited_label: format_time_label(edited_at, now_ts),
            additions: diff.additions,
            deletions: diff.deletions,
            truncated: diff.truncated,
            hunks: diff_hunks_view(diff.hunks),
        });
    }
    views
}

fn comment_revision_views(comment: &IssueComment, now_ts: i64) -> Vec<IssueCommentRevisionView> {
    let revisions: Vec<_> = comment
        .revisions
        .iter()
        .map(|revision| {
            (
                revision.body.as_str(),
                revision.edited_by.as_str(),
                revision.edited_at,
            )
        })
        .collect();
    comment_revision_views_from(&comment.body, &revisions, now_ts)
}

fn commit_display_summary(summary: &str) -> String {
    if summary.is_empty() {
        "(без сообщения)".to_string()
    } else {
        summary.to_string()
    }
}

fn commit_ref_view(owner: &str, repo: &str, commit: CommitSummary) -> CommitRefView {
    let url = format!("/repo/{owner}/{repo}/commit/{}", commit.id);
    let diff_url = format!("/repo/{owner}/{repo}/commit/{}/diff", commit.id);
    CommitRefView {
        id: commit.id,
        short_id: commit.short_id,
        summary: commit_display_summary(&commit.summary),
        author: commit.author,
        date_label: commit.date_label,
        url,
        diff_url,
    }
}

async fn render_repo_commits(
    config: &Config,
    authority: &str,
    owner: &str,
    repo: &str,
    username: Option<String>,
    branch: Option<&str>,
    page: usize,
) -> Response {
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };

    let repo_path = config.general.repos_base.join(owner).join(repo);
    let view = match history_view(&repo_path, branch, page, COMMITS_PER_PAGE) {
        Ok(view) => view,
        Err(TreeError::BranchNotFound) => return render_branch_not_found(),
        Err(TreeError::Other(error)) => {
            warn!("Failed to read history for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось прочитать историю коммитов",
            );
        }
        Err(_) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Коммит не найден",
                "Commit not found",
            );
        }
    };

    let RepoPageChrome {
        is_owner,
        admin,
        is_private,
        issues_enabled,
        ssh_user,
        default_branch,
    } = load_page_chrome(owner, &repo_path, username.as_deref(), &metadata).await;
    let current_branch = view.branch;
    let link_branch = explicit_branch(current_branch.as_deref(), default_branch.as_deref());
    let empty = current_branch.is_none();
    let needs_keyring = view.commits.iter().any(|commit| commit.signature.is_some());
    let mut keyring = load_keyring(needs_keyring).await;
    let pending = if needs_keyring {
        let signatures: Vec<&CommitSignature> = view
            .commits
            .iter()
            .filter_map(|commit| commit.signature.as_ref())
            .collect();
        enrich_keyring_with_keyservers(config, &mut keyring, &signatures).await
    } else {
        HashSet::new()
    };
    let commits = view
        .commits
        .into_iter()
        .map(|commit| commit_entry_view(owner, repo, commit, &keyring, &pending))
        .collect();
    let prev_url = view.has_prev.then(|| {
        branch_url(
            format!("/repo/{owner}/{repo}/commits?page={}", page - 1),
            link_branch,
        )
    });
    let next_url = view.has_next.then(|| {
        branch_url(
            format!("/repo/{owner}/{repo}/commits?page={}", page + 1),
            link_branch,
        )
    });
    let baseline_branch_url = format!("/repo/{owner}/{repo}/commits");
    let branches = build_branch_options(
        &baseline_branch_url,
        &view.branches,
        current_branch.as_deref(),
        default_branch.as_deref(),
    );
    let files_url = tree_url_at(owner, repo, None, link_branch, &[]);
    let (http_url, ssh_url) = clone_urls(config, authority, owner, repo, &ssh_user);

    Html(
        CommitsTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: admin,
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            issues_enabled,
            branch: current_branch,
            branches,
            files_url,
            commits,
            empty,
            prev_url,
            next_url,
            http_url,
            ssh_url,
        }
        .render_or_500(),
    )
    .into_response()
}

fn render_compare_selection_error() -> Response {
    render_error_page(
        StatusCode::BAD_REQUEST,
        "Сравнение коммитов",
        "Выберите ровно два коммита для сравнения",
    )
}

fn compare_diff_error(owner: &str, repo: &str, error: TreeError) -> Response {
    match error {
        TreeError::Other(message) => {
            warn!("Failed to compare commits for {owner}/{repo}: {message}");
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось построить diff",
            )
        }
        _ => render_commit_not_found(),
    }
}

async fn render_commit_diff(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<String>,
    rev: &str,
) -> Response {
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };

    let repo_path = config.general.repos_base.join(owner).join(repo);
    let diff = match crate::web::gui::diff::commit_diff(&repo_path, rev) {
        Ok(diff) => diff,
        Err(TreeError::Other(message)) => {
            warn!("Failed to build diff for {owner}/{repo} @ {rev}: {message}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось построить diff коммита",
            );
        }
        Err(_) => return render_commit_not_found(),
    };

    let RepoPageChrome {
        is_owner,
        admin,
        is_private,
        issues_enabled,
        ..
    } = load_page_chrome(owner, &repo_path, username.as_deref(), &metadata).await;
    let mut keyring = load_keyring(diff.commit.signature.is_some()).await;
    let pending = if let Some(signature) = diff.commit.signature.as_ref() {
        enrich_keyring_with_keyservers(config, &mut keyring, &[signature]).await
    } else {
        HashSet::new()
    };
    let signature = diff.commit.signature.as_ref().map(|signature| {
        commit_signature_view(verified_signature_status(&keyring, signature, &pending))
    });
    let summary = commit_display_summary(&diff.commit.summary);
    let message = if diff.commit.message.is_empty() {
        "(без сообщения)".to_string()
    } else {
        diff.commit.message
    };
    let commit_id = diff.commit.id;
    let commit_short_id = diff.commit.short_id;
    let author = diff.commit.author;
    let date_label = diff.commit.date_label;
    let is_merge = diff.commit.is_merge;
    let commit_url = format!("/repo/{owner}/{repo}/commit/{commit_id}");
    let history_url = history_branch_url(owner, repo, None);

    Html(
        CommitDiffTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: admin,
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            issues_enabled,
            commit_id,
            commit_short_id,
            summary,
            message,
            author,
            date_label,
            is_merge,
            signature,
            commit_url,
            history_url,
            note: diff.note,
            changes: diff_summary_view(diff.changes),
        }
        .render_or_500(),
    )
    .into_response()
}

async fn render_repo_compare(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<String>,
    raw_query: Option<&str>,
) -> Response {
    let metadata = match ensure_read_access(config, owner, repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };

    let selection = parse_compare_selection(raw_query);
    let repo_path = config.general.repos_base.join(owner).join(repo);
    let (from_rev, to_rev) = if selection.from.is_some() || selection.to.is_some() {
        let (Some(from), Some(to)) = (selection.from.as_deref(), selection.to.as_deref()) else {
            return render_compare_selection_error();
        };
        let (Some(from), Some(to)) = (parse_commit_rev(from), parse_commit_rev(to)) else {
            return render_commit_not_found();
        };
        (from.to_string(), to.to_string())
    } else if selection.commits.len() == 2 {
        let (Some(first), Some(second)) = (
            parse_commit_rev(&selection.commits[0]),
            parse_commit_rev(&selection.commits[1]),
        ) else {
            return render_commit_not_found();
        };
        match crate::web::gui::diff::order_commits(&repo_path, first, second) {
            Ok(pair) => pair,
            Err(error) => return compare_diff_error(owner, repo, error),
        }
    } else {
        return render_compare_selection_error();
    };

    let diff = match crate::web::gui::diff::compare_diff(&repo_path, &from_rev, &to_rev) {
        Ok(diff) => diff,
        Err(error) => return compare_diff_error(owner, repo, error),
    };
    let RepoPageChrome {
        is_owner,
        admin,
        is_private,
        issues_enabled,
        ..
    } = load_page_chrome(owner, &repo_path, username.as_deref(), &metadata).await;
    let history_url = history_branch_url(owner, repo, None);
    let files_url = tree_url_at(owner, repo, None, None, &[]);

    Html(
        CompareTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: admin,
            owner: owner.to_string(),
            repo: repo.to_string(),
            is_private,
            is_owner,
            issues_enabled,
            base: commit_ref_view(owner, repo, diff.base),
            head: commit_ref_view(owner, repo, diff.head),
            history_url,
            files_url,
            changes: diff_summary_view(diff.changes),
        }
        .render_or_500(),
    )
    .into_response()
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
            if metadata_mgr
                .metadata_access_allowed(&metadata, owner, username)
                .await
            {
                return Ok(metadata);
            }
            Err(render_repo_not_found())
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

// -------------------- Issues --------------------

const ISSUES_PER_PAGE: usize = 50;
const MAX_ISSUES_PAGE: i64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IssueFilter {
    Open,
    Closed,
    All,
}

impl IssueFilter {
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("closed") => Self::Closed,
            Some("all") => Self::All,
            _ => Self::Open,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::All => "all",
        }
    }

    const fn state(self) -> Option<IssueState> {
        match self {
            Self::Open => Some(IssueState::Open),
            Self::Closed => Some(IssueState::Closed),
            Self::All => None,
        }
    }
}

#[derive(Deserialize, Default)]
struct IssuesQuery {
    state: Option<String>,
    page: Option<String>,
}

#[derive(Deserialize, Default)]
struct IssueQuery {
    saved: Option<String>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct IssueForm {
    title: String,
    #[serde(default)]
    body: String,
}

#[derive(Deserialize)]
struct IssueCommentForm {
    body: String,
}

#[derive(Deserialize)]
struct IssueStateForm {
    state: String,
}

fn parse_page(raw: Option<&str>) -> i64 {
    raw.and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, MAX_ISSUES_PAGE)
}

fn parse_issue_number(raw: &str) -> Option<i64> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok().filter(|number| *number > 0)
}

fn render_issue_not_found() -> Response {
    render_error_page(StatusCode::NOT_FOUND, "Issue не найден", "Issue not found")
}

fn render_issues_disabled() -> Response {
    render_error_page(StatusCode::NOT_FOUND, "Issues отключены", "Issues disabled")
}

fn require_issues_enabled(metadata: &RepositoryMetadata) -> Result<(), Response> {
    if metadata.issues_enabled {
        Ok(())
    } else {
        Err(render_issues_disabled())
    }
}

fn render_forbidden_issue_action() -> Response {
    render_error_page(
        StatusCode::FORBIDDEN,
        "Доступ запрещён",
        "You cannot modify this issue",
    )
}

fn render_comment_not_found() -> Response {
    render_error_page(
        StatusCode::NOT_FOUND,
        "Комментарий не найден",
        "Comment not found",
    )
}

fn render_forbidden_comment_action() -> Response {
    render_error_page(
        StatusCode::FORBIDDEN,
        "Доступ запрещён",
        "You cannot edit this comment",
    )
}

fn render_forbidden_comment_delete() -> Response {
    render_error_page(
        StatusCode::FORBIDDEN,
        "Доступ запрещён",
        "You cannot delete this comment",
    )
}

fn find_issue_comment<'a>(
    issue: &'a Issue,
    raw_id: &str,
) -> Option<(mongodb::bson::oid::ObjectId, &'a IssueComment)> {
    let comment_id = parse_comment_id(raw_id)?;
    let id_hex = comment_id.to_hex();
    issue
        .comments
        .iter()
        .find(|comment| comment.id == id_hex)
        .map(|comment| (comment_id, comment))
}

fn format_comment_count(count: i64) -> String {
    let count = count.max(0);
    let last_two = count % 100;
    let last = count % 10;
    let word = if (11..=14).contains(&last_two) {
        "комментариев"
    } else {
        match last {
            1 => "комментарий",
            2..=4 => "комментария",
            _ => "комментариев",
        }
    };
    format!("{count} {word}")
}

fn issue_list_url(owner: &str, repo: &str, filter: IssueFilter, page: i64) -> String {
    let mut url = format!("/repo/{owner}/{repo}/issues?state={}", filter.as_str());
    if page > 1 {
        let _ = write!(url, "&page={page}");
    }
    url
}

fn issue_message(saved: Option<&str>) -> Option<String> {
    match saved {
        Some("created") => Some("Issue создан".to_string()),
        Some("comment") => Some("Комментарий добавлен".to_string()),
        Some("state") => Some("Статус issue обновлён".to_string()),
        Some("edited") => Some("Issue обновлён".to_string()),
        Some("comment_edited") => Some("Комментарий изменён".to_string()),
        Some("comment_unchanged") => Some("Комментарий не изменён".to_string()),
        Some("comment_deleted") => Some("Комментарий удалён".to_string()),
        _ => None,
    }
}

fn issue_redirect(
    owner: &str,
    repo: &str,
    number: i64,
    saved: Option<&str>,
    err: Option<&str>,
) -> Response {
    let mut url = format!("/repo/{owner}/{repo}/issues/{number}");
    if let Some(saved) = saved {
        url.push_str("?saved=");
        url.push_str(&utf8_percent_encode(saved, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

fn issue_comment_redirect(
    owner: &str,
    repo: &str,
    number: i64,
    comment_id: &str,
    saved: Option<&str>,
    err: Option<&str>,
) -> Response {
    let mut url = format!("/repo/{owner}/{repo}/issues/{number}");
    if let Some(saved) = saved {
        url.push_str("?saved=");
        url.push_str(&utf8_percent_encode(saved, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    let _ = write!(url, "#comment-{comment_id}");
    Redirect::to(&url).into_response()
}

fn build_issue_tabs(
    owner: &str,
    repo: &str,
    active: IssueFilter,
    counts: crate::issues::IssueCounts,
) -> Vec<IssueTabView> {
    vec![
        IssueTabView {
            label: "Открытые".to_string(),
            url: issue_list_url(owner, repo, IssueFilter::Open, 1),
            count: counts.open,
            active: active == IssueFilter::Open,
        },
        IssueTabView {
            label: "Закрытые".to_string(),
            url: issue_list_url(owner, repo, IssueFilter::Closed, 1),
            count: counts.closed,
            active: active == IssueFilter::Closed,
        },
        IssueTabView {
            label: "Все".to_string(),
            url: issue_list_url(owner, repo, IssueFilter::All, 1),
            count: counts.total(),
            active: active == IssueFilter::All,
        },
    ]
}

async fn can_modify_issue_for(
    owner: &str,
    username: &str,
    collaborators: &[String],
    issue_author: &str,
) -> bool {
    let db = crate::db::get();
    let admin = is_admin(username).await;
    let org_staff = is_organization_member(&db, owner, username).await;
    can_modify_issue_as(
        Some(username),
        owner,
        collaborators,
        issue_author,
        admin,
        org_staff,
    )
}

async fn can_edit_comment_for(
    owner: &str,
    username: &str,
    collaborators: &[String],
    comment_author: &str,
) -> bool {
    let db = crate::db::get();
    let admin = is_admin(username).await;
    let org_staff = is_organization_member(&db, owner, username).await;
    can_edit_comment_as(
        Some(username),
        owner,
        collaborators,
        comment_author,
        admin,
        org_staff,
    )
}

async fn load_issue_for_read(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<&str>,
    raw_number: &str,
) -> Result<(RepositoryMetadata, Issue), Response> {
    let metadata = ensure_read_access(config, owner, repo, username).await?;
    require_issues_enabled(&metadata)?;
    let Some(number) = parse_issue_number(raw_number) else {
        return Err(render_issue_not_found());
    };
    let manager = IssueManager::new(crate::db::get());
    match manager.get(owner, repo, number).await {
        Ok(Some(issue)) => Ok((metadata, issue)),
        Ok(None) => Err(render_issue_not_found()),
        Err(error) => {
            warn!("Failed to load issue #{number} for {owner}/{repo}: {error}");
            Err(render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить issue",
            ))
        }
    }
}

async fn issues_list(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    Query(query): Query<IssuesQuery>,
    State(config): State<Config>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let metadata = match ensure_read_access(&config, &owner, &repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    if let Err(response) = require_issues_enabled(&metadata) {
        return response;
    }
    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    let chrome = load_page_chrome(&owner, &repo_path, username.as_deref(), &metadata).await;
    let filter = IssueFilter::parse(query.state.as_deref());
    let page = parse_page(query.page.as_deref());
    let manager = IssueManager::new(crate::db::get());
    let counts = match manager.counts(&owner, &repo).await {
        Ok(counts) => counts,
        Err(error) => {
            warn!("Failed to count issues for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить issues",
            );
        }
    };
    let total = match filter {
        IssueFilter::Open => counts.open,
        IssueFilter::Closed => counts.closed,
        IssueFilter::All => counts.total(),
    };
    let page_u64 = u64::try_from(page).unwrap_or(1);
    let per_page = u64::try_from(ISSUES_PER_PAGE).unwrap_or(50);
    let skip = page_u64.saturating_sub(1).saturating_mul(per_page);
    let limit = i64::try_from(ISSUES_PER_PAGE).unwrap_or(50);
    let issues = match manager
        .list(&owner, &repo, filter.state(), skip, limit)
        .await
    {
        Ok(issues) => issues,
        Err(error) => {
            warn!("Failed to list issues for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить issues",
            );
        }
    };
    let now_ts = now_unix();
    let issue_entries = issues
        .into_iter()
        .map(|issue| {
            let is_open = issue.state == IssueState::Open;
            IssueEntryView {
                number: issue.number,
                title: issue.title,
                author: issue.author,
                state_class: if is_open { "open" } else { "closed" }.to_string(),
                state_label: if is_open {
                    "Открыт"
                } else {
                    "Закрыт"
                }
                .to_string(),
                comments_label: format_comment_count(issue.comment_count),
                created_label: format_time_label(issue.created_at, now_ts),
                updated_label: format_time_label(issue.updated_at, now_ts),
                url: format!("/repo/{owner}/{repo}/issues/{}", issue.number),
            }
        })
        .collect();
    let tabs = build_issue_tabs(&owner, &repo, filter, counts);
    let has_next = page_u64.saturating_mul(per_page) < total;
    let prev_url = (page > 1).then(|| issue_list_url(&owner, &repo, filter, page - 1));
    let next_url = has_next.then(|| issue_list_url(&owner, &repo, filter, page + 1));

    Html(
        IssuesTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: chrome.admin,
            owner: owner.clone(),
            repo: repo.clone(),
            is_private: chrome.is_private,
            is_owner: chrome.is_owner,
            tabs,
            issues: issue_entries,
            can_create: username.is_some(),
            new_issue_url: format!("/repo/{owner}/{repo}/issues/new"),
            issues_url: format!("/repo/{owner}/{repo}/issues"),
            files_url: tree_url_at(&owner, &repo, None, None, &[]),
            history_url: history_branch_url(&owner, &repo, None),
            prev_url,
            next_url,
            message: None,
            error: None,
        }
        .render_or_500(),
    )
    .into_response()
}

struct IssueFormPage<'a> {
    config: &'a Config,
    owner: &'a str,
    repo: &'a str,
    metadata: &'a RepositoryMetadata,
    username: &'a str,
    edit_number: Option<i64>,
    title_value: String,
    body_value: String,
    error: Option<String>,
    status: StatusCode,
}

async fn render_issue_form_page(page: IssueFormPage<'_>) -> Response {
    let repo_path = page
        .config
        .general
        .repos_base
        .join(page.owner)
        .join(page.repo);
    let chrome = load_page_chrome(page.owner, &repo_path, Some(page.username), page.metadata).await;
    let issues_url = format!("/repo/{}/{}/issues", page.owner, page.repo);
    let (heading, action_url, cancel_url, submit_label) = match page.edit_number {
        None => (
            "Новый issue".to_string(),
            format!("/repo/{}/{}/issues", page.owner, page.repo),
            issues_url.clone(),
            "Создать issue".to_string(),
        ),
        Some(number) => (
            "Редактировать issue".to_string(),
            format!("/repo/{}/{}/issues/{number}/edit", page.owner, page.repo),
            format!("/repo/{}/{}/issues/{number}", page.owner, page.repo),
            "Сохранить".to_string(),
        ),
    };
    let template = IssueFormTemplate {
        user: page.username.to_string(),
        avatar_initial: avatar_initial(Some(page.username)),
        is_admin: chrome.admin,
        owner: page.owner.to_string(),
        repo: page.repo.to_string(),
        is_private: chrome.is_private,
        is_owner: chrome.is_owner,
        heading,
        action_url,
        cancel_url,
        submit_label,
        title_value: page.title_value,
        body_value: page.body_value,
        error: page.error,
        issues_url,
        files_url: tree_url_at(page.owner, page.repo, None, None, &[]),
        history_url: history_branch_url(page.owner, page.repo, None),
    };
    (page.status, Html(template.render_or_500())).into_response()
}

async fn issue_new_form(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let metadata = match ensure_read_access(&config, &owner, &repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    if let Err(response) = require_issues_enabled(&metadata) {
        return response;
    }
    let Some(username) = username else {
        return Redirect::to("/login").into_response();
    };
    render_issue_form_page(IssueFormPage {
        config: &config,
        owner: &owner,
        repo: &repo,
        metadata: &metadata,
        username: &username,
        edit_number: None,
        title_value: String::new(),
        body_value: String::new(),
        error: None,
        status: StatusCode::OK,
    })
    .await
}

async fn issue_create_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueForm>,
) -> Response {
    let metadata = match ensure_read_access(&config, &owner, &repo, Some(&username)).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    if let Err(response) = require_issues_enabled(&metadata) {
        return response;
    }
    match validate_issue_fields(&form.title, &form.body) {
        Ok((title, body)) => {
            let manager = IssueManager::new(crate::db::get());
            match manager
                .create(&owner, &repo, &username, &title, &body, now_unix())
                .await
            {
                Ok(number) => Redirect::to(&format!(
                    "/repo/{owner}/{repo}/issues/{number}?saved=created"
                ))
                .into_response(),
                Err(error) => {
                    warn!("Failed to create issue in {owner}/{repo}: {error}");
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Не удалось создать issue",
                    )
                }
            }
        }
        Err(message) => {
            render_issue_form_page(IssueFormPage {
                config: &config,
                owner: &owner,
                repo: &repo,
                metadata: &metadata,
                username: &username,
                edit_number: None,
                title_value: form.title,
                body_value: form.body,
                error: Some(message.to_string()),
                status: StatusCode::BAD_REQUEST,
            })
            .await
        }
    }
}

async fn issue_view(
    user: Option<AuthUser>,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    Query(query): Query<IssueQuery>,
    State(config): State<Config>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, username.as_deref(), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    let chrome = load_page_chrome(&owner, &repo_path, username.as_deref(), &metadata).await;
    let org_staff = match username.as_deref() {
        Some(user) => is_organization_member(&crate::db::get(), &owner, user).await,
        None => false,
    };
    let can_modify = can_modify_issue_as(
        username.as_deref(),
        &owner,
        &metadata.collaborators,
        &issue.author,
        chrome.admin,
        org_staff,
    );
    let now_ts = now_unix();
    let base_url = format!("/repo/{owner}/{repo}/issues/{}", issue.number);
    let comments = issue
        .comments
        .iter()
        .map(|comment| IssueCommentView {
            id: comment.id.clone(),
            author: comment.author.clone(),
            author_initial: avatar_initial(Some(&comment.author)),
            body: comment.body.clone(),
            created_label: format_time_label(comment.created_at, now_ts),
            edited_label: comment_edited_label(comment, now_ts),
            can_edit: can_edit_comment_as(
                username.as_deref(),
                &owner,
                &metadata.collaborators,
                &comment.author,
                chrome.admin,
                org_staff,
            ),
            edit_url: format!("{base_url}/comments/{}/edit", comment.id),
            delete_url: format!("{base_url}/comments/{}/delete", comment.id),
            revisions: comment_revision_views(comment, now_ts),
        })
        .collect();
    let is_closed = issue.state == IssueState::Closed;
    let closed_note = issue.closed_at.map(|closed_at| {
        let actor = issue.closed_by.as_deref().unwrap_or("—");
        format!("закрыт: {actor} · {}", format_time_label(closed_at, now_ts))
    });
    let issues_url = format!("/repo/{owner}/{repo}/issues");
    let message = issue_message(query.saved.as_deref());
    let error = query.err.filter(|message| !message.is_empty());

    Html(
        IssueTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: chrome.admin,
            owner: owner.clone(),
            repo: repo.clone(),
            is_private: chrome.is_private,
            is_owner: chrome.is_owner,
            number: issue.number,
            title: issue.title,
            body: issue.body,
            author_initial: avatar_initial(Some(&issue.author)),
            author: issue.author,
            state_class: if is_closed { "closed" } else { "open" }.to_string(),
            state_label: if is_closed {
                "Закрыт"
            } else {
                "Открыт"
            }
            .to_string(),
            is_closed,
            created_label: format_time_label(issue.created_at, now_ts),
            updated_label: format_time_label(issue.updated_at, now_ts),
            closed_note,
            comments,
            can_modify,
            can_edit: can_modify,
            edit_url: format!("{base_url}/edit"),
            state_action: format!("{base_url}/state"),
            comment_action: format!("{base_url}/comments"),
            issues_url,
            files_url: tree_url_at(&owner, &repo, None, None, &[]),
            history_url: history_branch_url(&owner, &repo, None),
            message,
            error,
        }
        .render_or_500(),
    )
    .into_response()
}

async fn issue_comment_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueCommentForm>,
) -> Response {
    let (_, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    match validate_comment_body(&form.body) {
        Ok(body) => {
            let manager = IssueManager::new(crate::db::get());
            match manager
                .add_comment(&owner, &repo, issue.number, &username, &body, now_unix())
                .await
            {
                Ok(true) => issue_redirect(&owner, &repo, issue.number, Some("comment"), None),
                Ok(false) => render_issue_not_found(),
                Err(error) => {
                    warn!(
                        "Failed to add comment to issue #{} in {owner}/{repo}: {error}",
                        issue.number
                    );
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Не удалось добавить комментарий",
                    )
                }
            }
        }
        Err(message) => issue_redirect(&owner, &repo, issue.number, None, Some(message)),
    }
}

struct IssueCommentFormPage<'a> {
    config: &'a Config,
    owner: &'a str,
    repo: &'a str,
    metadata: &'a RepositoryMetadata,
    username: &'a str,
    number: i64,
    comment_id: &'a str,
    comment_author: &'a str,
    body_value: String,
    error: Option<String>,
    status: StatusCode,
}

async fn render_issue_comment_form_page(page: IssueCommentFormPage<'_>) -> Response {
    let repo_path = page
        .config
        .general
        .repos_base
        .join(page.owner)
        .join(page.repo);
    let chrome = load_page_chrome(page.owner, &repo_path, Some(page.username), page.metadata).await;
    let issues_url = format!("/repo/{}/{}/issues", page.owner, page.repo);
    let issue_page = format!("/repo/{}/{}/issues/{}", page.owner, page.repo, page.number);
    let action_url = format!("{issue_page}/comments/{}/edit", page.comment_id);
    let cancel_url = format!("{issue_page}#comment-{}", page.comment_id);
    let template = IssueCommentFormTemplate {
        user: page.username.to_string(),
        avatar_initial: avatar_initial(Some(page.username)),
        is_admin: chrome.admin,
        owner: page.owner.to_string(),
        repo: page.repo.to_string(),
        is_private: chrome.is_private,
        is_owner: chrome.is_owner,
        number: page.number,
        comment_author: page.comment_author.to_string(),
        heading: "Редактировать комментарий".to_string(),
        action_url,
        cancel_url,
        body_value: page.body_value,
        error: page.error,
        issues_url,
        issue_url: issue_page,
        files_url: tree_url_at(page.owner, page.repo, None, None, &[]),
        history_url: history_branch_url(page.owner, page.repo, None),
    };
    (page.status, Html(template.render_or_500())).into_response()
}

async fn issue_comment_edit_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number, comment_id)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some((_, comment)) = find_issue_comment(&issue, &comment_id) else {
        return render_comment_not_found();
    };
    if !can_edit_comment_for(&owner, &username, &metadata.collaborators, &comment.author).await {
        return render_forbidden_comment_action();
    }
    let comment_id = comment.id.clone();
    let comment_author = comment.author.clone();
    let body_value = comment.body.clone();
    render_issue_comment_form_page(IssueCommentFormPage {
        config: &config,
        owner: &owner,
        repo: &repo,
        metadata: &metadata,
        username: &username,
        number: issue.number,
        comment_id: &comment_id,
        comment_author: &comment_author,
        body_value,
        error: None,
        status: StatusCode::OK,
    })
    .await
}

async fn issue_comment_edit_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number, comment_id)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueCommentForm>,
) -> Response {
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some((parsed_id, comment)) = find_issue_comment(&issue, &comment_id) else {
        return render_comment_not_found();
    };
    if !can_edit_comment_for(&owner, &username, &metadata.collaborators, &comment.author).await {
        return render_forbidden_comment_action();
    }
    let issue_number = issue.number;
    let comment_id = comment.id.clone();
    let comment_author = comment.author.clone();
    let old_body = comment.body.clone();
    let new_body = match validate_comment_body(&form.body) {
        Ok(body) => body,
        Err(message) => {
            return render_issue_comment_form_page(IssueCommentFormPage {
                config: &config,
                owner: &owner,
                repo: &repo,
                metadata: &metadata,
                username: &username,
                number: issue_number,
                comment_id: &comment_id,
                comment_author: &comment_author,
                body_value: form.body,
                error: Some(message.to_string()),
                status: StatusCode::BAD_REQUEST,
            })
            .await;
        }
    };
    if new_body == old_body {
        return issue_comment_redirect(
            &owner,
            &repo,
            issue_number,
            &comment_id,
            Some("comment_unchanged"),
            None,
        );
    }
    let manager = IssueManager::new(crate::db::get());
    match manager
        .edit_comment(
            &owner,
            &repo,
            issue_number,
            parsed_id,
            &old_body,
            &new_body,
            &username,
            now_unix(),
        )
        .await
    {
        Ok(true) => issue_comment_redirect(
            &owner,
            &repo,
            issue_number,
            &comment_id,
            Some("comment_edited"),
            None,
        ),
        Ok(false) => render_comment_not_found(),
        Err(error) => {
            warn!(
                "Failed to edit comment {comment_id} on issue #{issue_number} in {owner}/{repo}: {error}"
            );
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось обновить комментарий",
            )
        }
    }
}

async fn issue_comment_delete_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number, comment_id)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some((parsed_id, comment)) = find_issue_comment(&issue, &comment_id) else {
        return render_comment_not_found();
    };
    if !can_edit_comment_for(&owner, &username, &metadata.collaborators, &comment.author).await {
        return render_forbidden_comment_delete();
    }
    let issue_number = issue.number;
    let comment_id = comment.id.clone();
    let manager = IssueManager::new(crate::db::get());
    match manager
        .delete_comment(&owner, &repo, issue_number, parsed_id, now_unix())
        .await
    {
        Ok(true) => issue_redirect(&owner, &repo, issue_number, Some("comment_deleted"), None),
        Ok(false) => render_comment_not_found(),
        Err(error) => {
            warn!(
                "Failed to delete comment {comment_id} on issue #{issue_number} in {owner}/{repo}: {error}"
            );
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось удалить комментарий",
            )
        }
    }
}

async fn issue_state_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueStateForm>,
) -> Response {
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_modify_issue_for(&owner, &username, &metadata.collaborators, &issue.author).await {
        return render_forbidden_issue_action();
    }
    let Some(state) = IssueState::parse(form.state.trim()) else {
        return render_error_page(
            StatusCode::BAD_REQUEST,
            "Неверное значение",
            "Статус должен быть open или closed",
        );
    };
    let manager = IssueManager::new(crate::db::get());
    match manager
        .set_state(&owner, &repo, issue.number, state, &username, now_unix())
        .await
    {
        Ok(true) => issue_redirect(&owner, &repo, issue.number, Some("state"), None),
        Ok(false) => render_issue_not_found(),
        Err(error) => {
            warn!(
                "Failed to update state of issue #{} in {owner}/{repo}: {error}",
                issue.number
            );
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось обновить статус issue",
            )
        }
    }
}

async fn issue_edit_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_modify_issue_for(&owner, &username, &metadata.collaborators, &issue.author).await {
        return render_forbidden_issue_action();
    }
    render_issue_form_page(IssueFormPage {
        config: &config,
        owner: &owner,
        repo: &repo,
        metadata: &metadata,
        username: &username,
        edit_number: Some(issue.number),
        title_value: issue.title,
        body_value: issue.body,
        error: None,
        status: StatusCode::OK,
    })
    .await
}

async fn issue_edit_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueForm>,
) -> Response {
    let (metadata, issue) =
        match load_issue_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_modify_issue_for(&owner, &username, &metadata.collaborators, &issue.author).await {
        return render_forbidden_issue_action();
    }
    match validate_issue_fields(&form.title, &form.body) {
        Ok((title, body)) => {
            let manager = IssueManager::new(crate::db::get());
            match manager
                .update_text(&owner, &repo, issue.number, &title, &body, now_unix())
                .await
            {
                Ok(true) => issue_redirect(&owner, &repo, issue.number, Some("edited"), None),
                Ok(false) => render_issue_not_found(),
                Err(error) => {
                    warn!(
                        "Failed to update issue #{} in {owner}/{repo}: {error}",
                        issue.number
                    );
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Не удалось обновить issue",
                    )
                }
            }
        }
        Err(message) => {
            render_issue_form_page(IssueFormPage {
                config: &config,
                owner: &owner,
                repo: &repo,
                metadata: &metadata,
                username: &username,
                edit_number: Some(issue.number),
                title_value: form.title,
                body_value: form.body,
                error: Some(message.to_string()),
                status: StatusCode::BAD_REQUEST,
            })
            .await
        }
    }
}

// -------------------- Pull requests --------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullFilter {
    Open,
    Merged,
    Closed,
    All,
}

impl PullFilter {
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("merged") => Self::Merged,
            Some("closed") => Self::Closed,
            Some("all") => Self::All,
            _ => Self::Open,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Merged => "merged",
            Self::Closed => "closed",
            Self::All => "all",
        }
    }

    const fn state(self) -> Option<PullState> {
        match self {
            Self::Open => Some(PullState::Open),
            Self::Merged => Some(PullState::Merged),
            Self::Closed => Some(PullState::Closed),
            Self::All => None,
        }
    }
}

#[derive(Deserialize, Default)]
struct PullsQuery {
    state: Option<String>,
    page: Option<String>,
}

#[derive(Deserialize, Default)]
struct PullNewQuery {
    from: Option<String>,
}

#[derive(Deserialize, Default)]
struct PullQuery {
    saved: Option<String>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct PullForm {
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    source_branch: String,
    #[serde(default)]
    target_branch: String,
    #[serde(default)]
    source_owner: String,
    #[serde(default)]
    source_repo: String,
}

fn render_pull_not_found() -> Response {
    render_error_page(
        StatusCode::NOT_FOUND,
        "Pull request не найден",
        "Pull request not found",
    )
}

fn render_forbidden_pull_action() -> Response {
    render_error_page(
        StatusCode::FORBIDDEN,
        "Доступ запрещён",
        "You cannot modify this pull request",
    )
}

fn pull_list_url(owner: &str, repo: &str, filter: PullFilter, page: i64) -> String {
    let mut url = format!("/repo/{owner}/{repo}/pulls?state={}", filter.as_str());
    if page > 1 {
        let _ = write!(url, "&page={page}");
    }
    url
}

fn pull_message(saved: Option<&str>) -> Option<String> {
    match saved {
        Some("created") => Some("Pull request создан".to_string()),
        Some("comment") => Some("Комментарий добавлен".to_string()),
        Some("state") => Some("Статус pull request обновлён".to_string()),
        Some("edited") => Some("Pull request обновлён".to_string()),
        Some("comment_edited") => Some("Комментарий изменён".to_string()),
        Some("comment_unchanged") => Some("Комментарий не изменён".to_string()),
        Some("comment_deleted") => Some("Комментарий удалён".to_string()),
        Some("merged") => Some("Pull request слит".to_string()),
        _ => None,
    }
}

fn pull_redirect(
    owner: &str,
    repo: &str,
    number: i64,
    saved: Option<&str>,
    err: Option<&str>,
) -> Response {
    let mut url = format!("/repo/{owner}/{repo}/pulls/{number}");
    if let Some(saved) = saved {
        url.push_str("?saved=");
        url.push_str(&utf8_percent_encode(saved, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

fn pull_comment_redirect(
    owner: &str,
    repo: &str,
    number: i64,
    comment_id: &str,
    saved: Option<&str>,
    err: Option<&str>,
) -> Response {
    let mut url = format!("/repo/{owner}/{repo}/pulls/{number}");
    if let Some(saved) = saved {
        url.push_str("?saved=");
        url.push_str(&utf8_percent_encode(saved, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    let _ = write!(url, "#comment-{comment_id}");
    Redirect::to(&url).into_response()
}

fn build_pull_tabs(
    owner: &str,
    repo: &str,
    active: PullFilter,
    counts: crate::pull_requests::PullCounts,
) -> Vec<PullTabView> {
    vec![
        PullTabView {
            label: "Открытые".to_string(),
            url: pull_list_url(owner, repo, PullFilter::Open, 1),
            count: counts.open,
            active: active == PullFilter::Open,
        },
        PullTabView {
            label: "Слитые".to_string(),
            url: pull_list_url(owner, repo, PullFilter::Merged, 1),
            count: counts.merged,
            active: active == PullFilter::Merged,
        },
        PullTabView {
            label: "Закрытые".to_string(),
            url: pull_list_url(owner, repo, PullFilter::Closed, 1),
            count: counts.closed,
            active: active == PullFilter::Closed,
        },
        PullTabView {
            label: "Все".to_string(),
            url: pull_list_url(owner, repo, PullFilter::All, 1),
            count: counts.total(),
            active: active == PullFilter::All,
        },
    ]
}

async fn can_modify_pull_for(
    owner: &str,
    username: &str,
    collaborators: &[String],
    author: &str,
) -> bool {
    let db = crate::db::get();
    let admin = is_admin(username).await;
    let org_staff = is_organization_member(&db, owner, username).await;
    can_modify_pull_as(
        Some(username),
        owner,
        collaborators,
        author,
        admin,
        org_staff,
    )
}

async fn can_edit_pull_comment_for(
    owner: &str,
    username: &str,
    collaborators: &[String],
    comment_author: &str,
) -> bool {
    let db = crate::db::get();
    let admin = is_admin(username).await;
    let org_staff = is_organization_member(&db, owner, username).await;
    can_edit_pull_comment_as(
        Some(username),
        owner,
        collaborators,
        comment_author,
        admin,
        org_staff,
    )
}

async fn can_merge_pull_for(owner: &str, username: &str) -> bool {
    let db = crate::db::get();
    let admin = is_admin(username).await;
    let org_staff = is_organization_member(&db, owner, username).await;
    can_merge_pull(Some(username), owner, org_staff, admin)
}

async fn load_pull_for_read(
    config: &Config,
    owner: &str,
    repo: &str,
    username: Option<&str>,
    raw_number: &str,
) -> Result<(RepositoryMetadata, PullRequest), Response> {
    let metadata = ensure_read_access(config, owner, repo, username).await?;
    let Some(number) = parse_issue_number(raw_number) else {
        return Err(render_pull_not_found());
    };
    let manager = PullRequestManager::new(crate::db::get());
    match manager.get(owner, repo, number).await {
        Ok(Some(pull)) => Ok((metadata, pull)),
        Ok(None) => Err(render_pull_not_found()),
        Err(error) => {
            warn!("Failed to load pull request #{number} for {owner}/{repo}: {error}");
            Err(render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить pull request",
            ))
        }
    }
}

fn find_pull_comment<'a>(
    pull: &'a PullRequest,
    raw_id: &str,
) -> Option<(mongodb::bson::oid::ObjectId, &'a PullComment)> {
    let comment_id = parse_comment_id(raw_id)?;
    let id_hex = comment_id.to_hex();
    pull.comments
        .iter()
        .find(|comment| comment.id == id_hex)
        .map(|comment| (comment_id, comment))
}

fn pull_comment_edited_label(comment: &PullComment, now_ts: i64) -> Option<String> {
    let (editor, edited_at) = if let Some(revision) = comment.revisions.last() {
        (revision.edited_by.as_str(), revision.edited_at)
    } else {
        (comment.edited_by.as_deref()?, comment.edited_at?)
    };
    Some(format!(
        "изменён {} · {}",
        editor,
        format_time_label(edited_at, now_ts)
    ))
}

fn pull_comment_revision_views(
    comment: &PullComment,
    now_ts: i64,
) -> Vec<IssueCommentRevisionView> {
    let revisions: Vec<_> = comment
        .revisions
        .iter()
        .map(|revision| {
            (
                revision.body.as_str(),
                revision.edited_by.as_str(),
                revision.edited_at,
            )
        })
        .collect();
    comment_revision_views_from(&comment.body, &revisions, now_ts)
}

const fn empty_diff_summary() -> DiffSummaryView {
    DiffSummaryView {
        files: Vec::new(),
        total_files: 0,
        additions: 0,
        deletions: 0,
        truncated: false,
    }
}

async fn pulls_list(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    Query(query): Query<PullsQuery>,
    State(config): State<Config>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let metadata = match ensure_read_access(&config, &owner, &repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    let chrome = load_page_chrome(&owner, &repo_path, username.as_deref(), &metadata).await;
    let filter = PullFilter::parse(query.state.as_deref());
    let page = parse_page(query.page.as_deref());
    let manager = PullRequestManager::new(crate::db::get());
    let counts = match manager.counts(&owner, &repo).await {
        Ok(counts) => counts,
        Err(error) => {
            warn!("Failed to count pull requests for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить pull requests",
            );
        }
    };
    let total = match filter {
        PullFilter::Open => counts.open,
        PullFilter::Merged => counts.merged,
        PullFilter::Closed => counts.closed,
        PullFilter::All => counts.total(),
    };
    let page_u64 = u64::try_from(page).unwrap_or(1);
    let per_page = u64::try_from(ISSUES_PER_PAGE).unwrap_or(50);
    let skip = page_u64.saturating_sub(1).saturating_mul(per_page);
    let limit = i64::try_from(ISSUES_PER_PAGE).unwrap_or(50);
    let pulls = match manager
        .list(&owner, &repo, filter.state(), skip, limit)
        .await
    {
        Ok(pulls) => pulls,
        Err(error) => {
            warn!("Failed to list pull requests for {owner}/{repo}: {error}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить pull requests",
            );
        }
    };
    let now_ts = now_unix();
    let pull_entries = pulls
        .into_iter()
        .map(|pull| PullEntryView {
            number: pull.number,
            title: pull.title,
            author: pull.author,
            state_class: pull.state.as_str().to_string(),
            state_label: pull.state.label().to_string(),
            branches_label: format!("{} → {}", pull.source_branch, pull.target_branch),
            comments_label: format_comment_count(pull.comment_count),
            created_label: format_time_label(pull.created_at, now_ts),
            updated_label: format_time_label(pull.updated_at, now_ts),
            url: format!("/repo/{owner}/{repo}/pulls/{}", pull.number),
        })
        .collect();
    let tabs = build_pull_tabs(&owner, &repo, filter, counts);
    let has_next = page_u64.saturating_mul(per_page) < total;
    let prev_url = (page > 1).then(|| pull_list_url(&owner, &repo, filter, page - 1));
    let next_url = has_next.then(|| pull_list_url(&owner, &repo, filter, page + 1));

    Html(
        PullsTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: chrome.admin,
            owner: owner.clone(),
            repo: repo.clone(),
            is_private: chrome.is_private,
            is_owner: chrome.is_owner,
            issues_enabled: metadata.issues_enabled,
            tabs,
            pulls: pull_entries,
            can_create: username.is_some(),
            new_pull_url: format!("/repo/{owner}/{repo}/pulls/new"),
            pulls_url: format!("/repo/{owner}/{repo}/pulls"),
            issues_url: format!("/repo/{owner}/{repo}/issues"),
            files_url: tree_url_at(&owner, &repo, None, None, &[]),
            history_url: history_branch_url(&owner, &repo, None),
            prev_url,
            next_url,
            message: None,
            error: None,
        }
        .render_or_500(),
    )
    .into_response()
}

fn parse_repo_reference(raw: &str) -> Option<(String, String)> {
    let (owner, repo) = raw.trim().split_once('/')?;
    if !is_valid_username(owner) || !is_valid_repo_name(repo) || owner == "public" {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

async fn fork_ancestors(owner: &str, repo: &str) -> anyhow::Result<HashSet<(String, String)>> {
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let mut ancestors = HashSet::new();
    let mut current = (owner.to_string(), repo.to_string());
    for _ in 0..64 {
        if !ancestors.insert(current.clone()) {
            break;
        }
        let metadata = metadata_mgr.get_metadata(&current.0, &current.1).await?;
        let Some(origin) = metadata.fork_of else {
            break;
        };
        current = (origin.owner, origin.repo);
    }
    Ok(ancestors)
}

async fn same_fork_network(
    source_owner: &str,
    source_repo: &str,
    target_owner: &str,
    target_repo: &str,
) -> anyhow::Result<bool> {
    if source_owner == target_owner && source_repo == target_repo {
        return Ok(true);
    }
    let source_ancestors = fork_ancestors(source_owner, source_repo).await?;
    let target_ancestors = fork_ancestors(target_owner, target_repo).await?;
    Ok(source_ancestors
        .iter()
        .any(|ancestor| target_ancestors.contains(ancestor)))
}

async fn ensure_pull_source_accessible(
    config: &Config,
    owner: &str,
    repo: &str,
    source_owner: &str,
    source_repo: &str,
    username: &str,
) -> Result<(), Response> {
    if source_owner == owner && source_repo == repo {
        return Ok(());
    }
    ensure_read_access(config, source_owner, source_repo, Some(username)).await?;
    match same_fork_network(source_owner, source_repo, owner, repo).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(render_error_page(
            StatusCode::BAD_REQUEST,
            "Недопустимый источник",
            "Source repository is not in the same fork network",
        )),
        Err(error) => {
            warn!(
                "Failed to check fork network for {source_owner}/{source_repo} -> {owner}/{repo}: {error}"
            );
            Err(render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось проверить сеть форков",
            ))
        }
    }
}

struct PullFormPage<'a> {
    config: &'a Config,
    owner: &'a str,
    repo: &'a str,
    metadata: &'a RepositoryMetadata,
    username: &'a str,
    edit_number: Option<i64>,
    title_value: String,
    body_value: String,
    source_value: String,
    target_value: String,
    source_owner: String,
    source_repo: String,
    source_branches: Vec<String>,
    target_branches: Vec<String>,
    error: Option<String>,
    status: StatusCode,
}

async fn render_pull_form_page(page: PullFormPage<'_>) -> Response {
    let repo_path = page
        .config
        .general
        .repos_base
        .join(page.owner)
        .join(page.repo);
    let chrome = load_page_chrome(page.owner, &repo_path, Some(page.username), page.metadata).await;
    let pulls_url = format!("/repo/{}/{}/pulls", page.owner, page.repo);
    let is_edit = page.edit_number.is_some();
    let (heading, action_url, cancel_url, submit_label) = match page.edit_number {
        None => (
            "Новый pull request".to_string(),
            pulls_url.clone(),
            pulls_url.clone(),
            "Создать pull request".to_string(),
        ),
        Some(number) => (
            "Редактировать pull request".to_string(),
            format!("/repo/{}/{}/pulls/{number}/edit", page.owner, page.repo),
            format!("/repo/{}/{}/pulls/{number}", page.owner, page.repo),
            "Сохранить".to_string(),
        ),
    };
    let source_branches = page
        .source_branches
        .into_iter()
        .map(|name| PullBranchOptionView {
            selected: name == page.source_value,
            name,
        })
        .collect();
    let target_branches = page
        .target_branches
        .into_iter()
        .map(|name| PullBranchOptionView {
            selected: name == page.target_value,
            name,
        })
        .collect();
    let same_repo = page.source_owner == page.owner && page.source_repo == page.repo;
    let source_repo_label =
        (!same_repo).then(|| format!("{}/{}", page.source_owner, page.source_repo));
    let template = PullFormTemplate {
        user: page.username.to_string(),
        avatar_initial: avatar_initial(Some(page.username)),
        is_admin: chrome.admin,
        owner: page.owner.to_string(),
        repo: page.repo.to_string(),
        is_private: chrome.is_private,
        is_owner: chrome.is_owner,
        heading,
        action_url,
        cancel_url,
        submit_label,
        is_edit,
        title_value: page.title_value,
        body_value: page.body_value,
        source_value: page.source_value,
        target_value: page.target_value,
        source_owner_value: page.source_owner,
        source_repo_value: page.source_repo,
        source_repo_label,
        source_branches,
        target_branches,
        error: page.error,
        pulls_url,
        files_url: tree_url_at(page.owner, page.repo, None, None, &[]),
        history_url: history_branch_url(page.owner, page.repo, None),
    };
    (page.status, Html(template.render_or_500())).into_response()
}

async fn pull_new_form(
    user: Option<AuthUser>,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    Query(query): Query<PullNewQuery>,
    State(config): State<Config>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let metadata = match ensure_read_access(&config, &owner, &repo, username.as_deref()).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let Some(username) = username else {
        return Redirect::to("/login").into_response();
    };
    let (source_owner, source_repo) = match query
        .from
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        None => (owner.clone(), repo.clone()),
        Some(raw) => match parse_repo_reference(raw) {
            Some(coords) => coords,
            None => {
                return render_error_page(
                    StatusCode::BAD_REQUEST,
                    "Неверный репозиторий-источник",
                    "Invalid source repository",
                );
            }
        },
    };
    let same_repo = source_owner == owner && source_repo == repo;
    if let Err(response) = ensure_pull_source_accessible(
        &config,
        &owner,
        &repo,
        &source_owner,
        &source_repo,
        &username,
    )
    .await
    {
        return response;
    }
    let target_path = config.general.repos_base.join(&owner).join(&repo);
    let source_path = config
        .general
        .repos_base
        .join(&source_owner)
        .join(&source_repo);
    let target_branches = crate::git::default_branch::local_branches(&target_path);
    let source_branches = if same_repo {
        target_branches.clone()
    } else {
        crate::git::default_branch::local_branches(&source_path)
    };
    let default_target = crate::git::default_branch::name(&target_path)
        .filter(|name| target_branches.contains(name))
        .or_else(|| target_branches.first().cloned())
        .unwrap_or_default();
    let default_source = if same_repo {
        source_branches
            .iter()
            .find(|name| **name != default_target)
            .cloned()
            .or_else(|| source_branches.first().cloned())
            .unwrap_or_default()
    } else {
        crate::git::default_branch::name(&source_path)
            .filter(|name| source_branches.contains(name))
            .or_else(|| source_branches.first().cloned())
            .unwrap_or_default()
    };
    let error = if source_branches.is_empty() {
        Some("В исходном репозитории нет веток".to_string())
    } else if target_branches.is_empty() {
        Some("В целевом репозитории нет веток".to_string())
    } else if same_repo && target_branches.len() < 2 {
        Some("Для создания pull request нужно минимум две локальные ветки".to_string())
    } else {
        None
    };
    render_pull_form_page(PullFormPage {
        config: &config,
        owner: &owner,
        repo: &repo,
        metadata: &metadata,
        username: &username,
        edit_number: None,
        title_value: String::new(),
        body_value: String::new(),
        source_value: default_source,
        target_value: default_target,
        source_owner,
        source_repo,
        source_branches,
        target_branches,
        error,
        status: StatusCode::OK,
    })
    .await
}

fn parse_pull_form_source(
    owner: &str,
    repo: &str,
    form: &PullForm,
) -> Result<(String, String), Response> {
    let raw_source_owner = form.source_owner.trim();
    let raw_source_repo = form.source_repo.trim();
    if raw_source_owner.is_empty() && raw_source_repo.is_empty() {
        return Ok((owner.to_string(), repo.to_string()));
    }
    parse_repo_reference(&format!("{raw_source_owner}/{raw_source_repo}")).ok_or_else(|| {
        render_error_page(
            StatusCode::BAD_REQUEST,
            "Неверный репозиторий-источник",
            "Invalid source repository",
        )
    })
}

async fn pull_create_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<PullForm>,
) -> Response {
    let metadata = match ensure_read_access(&config, &owner, &repo, Some(&username)).await {
        Ok(metadata) => metadata,
        Err(response) => return response,
    };
    let (source_owner, source_repo) = match parse_pull_form_source(&owner, &repo, &form) {
        Ok(coords) => coords,
        Err(response) => return response,
    };
    let same_repo = source_owner == owner && source_repo == repo;
    if let Err(response) = ensure_pull_source_accessible(
        &config,
        &owner,
        &repo,
        &source_owner,
        &source_repo,
        &username,
    )
    .await
    {
        return response;
    }
    let target_path = config.general.repos_base.join(&owner).join(&repo);
    let source_path = config
        .general
        .repos_base
        .join(&source_owner)
        .join(&source_repo);
    let target_branches = crate::git::default_branch::local_branches(&target_path);
    let source_branches = if same_repo {
        target_branches.clone()
    } else {
        crate::git::default_branch::local_branches(&source_path)
    };
    let validated = validate_pull_fields(&form.title, &form.body).and_then(|(title, body)| {
        validate_pull_branches_for(&form.source_branch, &form.target_branch, same_repo)
            .map(|(source, target)| (title, body, source, target))
    });
    let result = validated.and_then(|(title, body, source, target)| {
        if !source_branches.contains(&source) {
            return Err("Исходная ветка не найдена");
        }
        if !target_branches.contains(&target) {
            return Err("Целевая ветка не найдена");
        }
        Ok((title, body, source, target))
    });
    match result {
        Ok((title, body, source, target)) => {
            let manager = PullRequestManager::new(crate::db::get());
            match manager
                .create(
                    &owner,
                    &repo,
                    &source_owner,
                    &source_repo,
                    &username,
                    &title,
                    &body,
                    &source,
                    &target,
                    now_unix(),
                )
                .await
            {
                Ok(number) => pull_redirect(&owner, &repo, number, Some("created"), None),
                Err(error) => {
                    warn!("Failed to create pull request in {owner}/{repo}: {error}");
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Не удалось создать pull request",
                    )
                }
            }
        }
        Err(message) => {
            render_pull_form_page(PullFormPage {
                config: &config,
                owner: &owner,
                repo: &repo,
                metadata: &metadata,
                username: &username,
                edit_number: None,
                title_value: form.title,
                body_value: form.body,
                source_value: form.source_branch,
                target_value: form.target_branch,
                source_owner,
                source_repo,
                source_branches,
                target_branches,
                error: Some(message.to_string()),
                status: StatusCode::BAD_REQUEST,
            })
            .await
        }
    }
}

struct PullCommentViewContext<'a> {
    username: Option<&'a str>,
    owner: &'a str,
    metadata: &'a RepositoryMetadata,
    chrome: &'a RepoPageChrome,
    org_staff: bool,
}

fn pull_comment_views(
    pull: &PullRequest,
    context: &PullCommentViewContext<'_>,
    now_ts: i64,
    base_url: &str,
) -> Vec<IssueCommentView> {
    pull.comments
        .iter()
        .map(|comment| IssueCommentView {
            id: comment.id.clone(),
            author: comment.author.clone(),
            author_initial: avatar_initial(Some(&comment.author)),
            body: comment.body.clone(),
            created_label: format_time_label(comment.created_at, now_ts),
            edited_label: pull_comment_edited_label(comment, now_ts),
            can_edit: can_edit_pull_comment_as(
                context.username,
                context.owner,
                &context.metadata.collaborators,
                &comment.author,
                context.chrome.admin,
                context.org_staff,
            ),
            edit_url: format!("{base_url}/comments/{}/edit", comment.id),
            delete_url: format!("{base_url}/comments/{}/delete", comment.id),
            revisions: pull_comment_revision_views(comment, now_ts),
        })
        .collect()
}

fn pull_changes_view(
    repos_base: &std::path::Path,
    owner: &str,
    repo: &str,
    pull: &PullRequest,
) -> (DiffSummaryView, Option<String>) {
    let target_path = repos_base.join(owner).join(repo);
    let result = if pull.source_owner == owner && pull.source_repo == repo {
        crate::web::gui::diff::branch_diff(&target_path, &pull.source_branch, &pull.target_branch)
    } else {
        let source_path = repos_base.join(&pull.source_owner).join(&pull.source_repo);
        crate::web::gui::diff::branch_diff_from_repo(
            &target_path,
            &source_path,
            &pull.source_branch,
            &pull.target_branch,
        )
    };
    match result {
        Ok(branch_diff) => (diff_summary_view(branch_diff.changes), None),
        Err(error) => {
            warn!(
                "Failed to build diff for pull request #{} in {owner}/{repo}: {error:?}",
                pull.number
            );
            (
                empty_diff_summary(),
                Some(
                    "Не удалось построить diff: одна из веток pull request не найдена".to_string(),
                ),
            )
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn pull_view(
    user: Option<AuthUser>,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    Query(query): Query<PullQuery>,
    State(config): State<Config>,
) -> Response {
    let username = user.map(|AuthUser(name)| name);
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, username.as_deref(), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    let chrome = load_page_chrome(&owner, &repo_path, username.as_deref(), &metadata).await;
    let org_staff = match username.as_deref() {
        Some(user) => is_organization_member(&crate::db::get(), &owner, user).await,
        None => false,
    };
    let can_modify = can_modify_pull_as(
        username.as_deref(),
        &owner,
        &metadata.collaborators,
        &pull.author,
        chrome.admin,
        org_staff,
    );
    let is_merged = pull.state == PullState::Merged;
    let is_open = pull.state == PullState::Open;
    let is_closed = pull.state == PullState::Closed;
    let can_merge = is_open
        && metadata.mirror.is_none()
        && can_merge_pull(username.as_deref(), &owner, org_staff, chrome.admin);
    let now_ts = now_unix();
    let base_url = format!("/repo/{owner}/{repo}/pulls/{}", pull.number);
    let comment_context = PullCommentViewContext {
        username: username.as_deref(),
        owner: &owner,
        metadata: &metadata,
        chrome: &chrome,
        org_staff,
    };
    let comments = pull_comment_views(&pull, &comment_context, now_ts, &base_url);
    let closed_note = pull.closed_at.map(|closed_at| {
        let actor = pull.closed_by.as_deref().unwrap_or("—");
        format!("закрыт: {actor} · {}", format_time_label(closed_at, now_ts))
    });
    let merged_note = pull.merged_at.map(|merged_at| {
        let actor = pull.merged_by.as_deref().unwrap_or("—");
        format!("слит: {actor} · {}", format_time_label(merged_at, now_ts))
    });
    let merged_commit_short = pull
        .merge_commit
        .as_deref()
        .map(|commit| commit.chars().take(7).collect::<String>());
    let merged_commit_url = pull
        .merge_commit
        .as_deref()
        .map(|commit| format!("/repo/{owner}/{repo}/commit/{commit}"));

    let source_repo_label = (pull.source_owner != owner || pull.source_repo != repo)
        .then(|| format!("{}/{}", pull.source_owner, pull.source_repo));
    let source_repo_url = match source_repo_label.as_ref() {
        Some(_) => {
            let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
            let visible = repo_exists(&config, &pull.source_owner, &pull.source_repo)
                && match metadata_mgr
                    .get_metadata(&pull.source_owner, &pull.source_repo)
                    .await
                {
                    Ok(source_metadata) => {
                        metadata_mgr
                            .metadata_access_allowed(
                                &source_metadata,
                                &pull.source_owner,
                                username.as_deref(),
                            )
                            .await
                    }
                    Err(error) => {
                        warn!(
                            "Failed to load metadata for pull request source {}/{}: {error}",
                            pull.source_owner, pull.source_repo
                        );
                        false
                    }
                };
            visible.then(|| format!("/repo/{}/{}", pull.source_owner, pull.source_repo))
        }
        None => None,
    };
    let (changes, diff_error) = {
        let _guard = mirror::MIRROR_LOCK.lock().await;
        pull_changes_view(&config.general.repos_base, &owner, &repo, &pull)
    };
    let error = query
        .err
        .filter(|message| !message.is_empty())
        .or(diff_error);
    let pulls_url = format!("/repo/{owner}/{repo}/pulls");
    let issues_url = format!("/repo/{owner}/{repo}/issues");

    Html(
        PullTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(username.as_deref()),
            is_admin: chrome.admin,
            owner: owner.clone(),
            repo: repo.clone(),
            is_private: chrome.is_private,
            is_owner: chrome.is_owner,
            issues_enabled: metadata.issues_enabled,
            number: pull.number,
            title: pull.title,
            body: pull.body,
            author_initial: avatar_initial(Some(&pull.author)),
            author: pull.author,
            state_class: pull.state.as_str().to_string(),
            state_label: pull.state.label().to_string(),
            is_open,
            is_closed,
            is_merged,
            source_branch: pull.source_branch,
            target_branch: pull.target_branch,
            source_repo_label,
            source_repo_url,
            created_label: format_time_label(pull.created_at, now_ts),
            updated_label: format_time_label(pull.updated_at, now_ts),
            closed_note,
            merged_note,
            merged_commit_short,
            merged_commit_url,
            comments,
            can_modify,
            can_merge,
            can_edit: can_modify,
            edit_url: format!("{base_url}/edit"),
            state_action: format!("{base_url}/state"),
            merge_action: format!("{base_url}/merge"),
            comment_action: format!("{base_url}/comments"),
            pulls_url,
            issues_url,
            files_url: tree_url_at(&owner, &repo, None, None, &[]),
            history_url: history_branch_url(&owner, &repo, None),
            changes,
            message: pull_message(query.saved.as_deref()),
            error,
        }
        .render_or_500(),
    )
    .into_response()
}

async fn pull_edit_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_modify_pull_for(&owner, &username, &metadata.collaborators, &pull.author).await {
        return render_forbidden_pull_action();
    }
    render_pull_form_page(PullFormPage {
        config: &config,
        owner: &owner,
        repo: &repo,
        metadata: &metadata,
        username: &username,
        edit_number: Some(pull.number),
        title_value: pull.title,
        body_value: pull.body,
        source_value: pull.source_branch,
        target_value: pull.target_branch,
        source_owner: pull.source_owner,
        source_repo: pull.source_repo,
        source_branches: Vec::new(),
        target_branches: Vec::new(),
        error: None,
        status: StatusCode::OK,
    })
    .await
}

async fn pull_edit_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<PullForm>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_modify_pull_for(&owner, &username, &metadata.collaborators, &pull.author).await {
        return render_forbidden_pull_action();
    }
    match validate_pull_fields(&form.title, &form.body) {
        Ok((title, body)) => {
            let manager = PullRequestManager::new(crate::db::get());
            match manager
                .update_text(&owner, &repo, pull.number, &title, &body, now_unix())
                .await
            {
                Ok(true) => pull_redirect(&owner, &repo, pull.number, Some("edited"), None),
                Ok(false) => render_pull_not_found(),
                Err(error) => {
                    warn!(
                        "Failed to update pull request #{} in {owner}/{repo}: {error}",
                        pull.number
                    );
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Не удалось обновить pull request",
                    )
                }
            }
        }
        Err(message) => {
            render_pull_form_page(PullFormPage {
                config: &config,
                owner: &owner,
                repo: &repo,
                metadata: &metadata,
                username: &username,
                edit_number: Some(pull.number),
                title_value: form.title,
                body_value: form.body,
                source_value: pull.source_branch,
                target_value: pull.target_branch,
                source_owner: pull.source_owner,
                source_repo: pull.source_repo,
                source_branches: Vec::new(),
                target_branches: Vec::new(),
                error: Some(message.to_string()),
                status: StatusCode::BAD_REQUEST,
            })
            .await
        }
    }
}

async fn pull_comment_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueCommentForm>,
) -> Response {
    let (_, pull) = match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    match validate_pull_comment_body(&form.body) {
        Ok(body) => {
            let manager = PullRequestManager::new(crate::db::get());
            match manager
                .add_comment(&owner, &repo, pull.number, &username, &body, now_unix())
                .await
            {
                Ok(true) => pull_redirect(&owner, &repo, pull.number, Some("comment"), None),
                Ok(false) => render_pull_not_found(),
                Err(error) => {
                    warn!(
                        "Failed to add comment to pull request #{} in {owner}/{repo}: {error}",
                        pull.number
                    );
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Не удалось добавить комментарий",
                    )
                }
            }
        }
        Err(message) => pull_redirect(&owner, &repo, pull.number, None, Some(message)),
    }
}

struct PullCommentFormPage<'a> {
    config: &'a Config,
    owner: &'a str,
    repo: &'a str,
    metadata: &'a RepositoryMetadata,
    username: &'a str,
    number: i64,
    comment_id: &'a str,
    comment_author: &'a str,
    body_value: String,
    error: Option<String>,
    status: StatusCode,
}

async fn render_pull_comment_form_page(page: PullCommentFormPage<'_>) -> Response {
    let repo_path = page
        .config
        .general
        .repos_base
        .join(page.owner)
        .join(page.repo);
    let chrome = load_page_chrome(page.owner, &repo_path, Some(page.username), page.metadata).await;
    let pulls_url = format!("/repo/{}/{}/pulls", page.owner, page.repo);
    let pull_page = format!("/repo/{}/{}/pulls/{}", page.owner, page.repo, page.number);
    let action_url = format!("{pull_page}/comments/{}/edit", page.comment_id);
    let cancel_url = format!("{pull_page}#comment-{}", page.comment_id);
    let template = PullCommentFormTemplate {
        user: page.username.to_string(),
        avatar_initial: avatar_initial(Some(page.username)),
        is_admin: chrome.admin,
        owner: page.owner.to_string(),
        repo: page.repo.to_string(),
        is_private: chrome.is_private,
        is_owner: chrome.is_owner,
        number: page.number,
        comment_author: page.comment_author.to_string(),
        heading: "Редактировать комментарий".to_string(),
        action_url,
        cancel_url,
        body_value: page.body_value,
        error: page.error,
        pulls_url,
        pull_url: pull_page,
        files_url: tree_url_at(page.owner, page.repo, None, None, &[]),
        history_url: history_branch_url(page.owner, page.repo, None),
    };
    (page.status, Html(template.render_or_500())).into_response()
}

async fn pull_comment_edit_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number, comment_id)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some((_, comment)) = find_pull_comment(&pull, &comment_id) else {
        return render_comment_not_found();
    };
    if !can_edit_pull_comment_for(&owner, &username, &metadata.collaborators, &comment.author).await
    {
        return render_forbidden_comment_action();
    }
    let comment_id = comment.id.clone();
    let comment_author = comment.author.clone();
    let body_value = comment.body.clone();
    render_pull_comment_form_page(PullCommentFormPage {
        config: &config,
        owner: &owner,
        repo: &repo,
        metadata: &metadata,
        username: &username,
        number: pull.number,
        comment_id: &comment_id,
        comment_author: &comment_author,
        body_value,
        error: None,
        status: StatusCode::OK,
    })
    .await
}

async fn pull_comment_edit_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number, comment_id)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueCommentForm>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some((parsed_id, comment)) = find_pull_comment(&pull, &comment_id) else {
        return render_comment_not_found();
    };
    if !can_edit_pull_comment_for(&owner, &username, &metadata.collaborators, &comment.author).await
    {
        return render_forbidden_comment_action();
    }
    let pull_number = pull.number;
    let comment_id = comment.id.clone();
    let comment_author = comment.author.clone();
    let old_body = comment.body.clone();
    let new_body = match validate_pull_comment_body(&form.body) {
        Ok(body) => body,
        Err(message) => {
            return render_pull_comment_form_page(PullCommentFormPage {
                config: &config,
                owner: &owner,
                repo: &repo,
                metadata: &metadata,
                username: &username,
                number: pull_number,
                comment_id: &comment_id,
                comment_author: &comment_author,
                body_value: form.body,
                error: Some(message.to_string()),
                status: StatusCode::BAD_REQUEST,
            })
            .await;
        }
    };
    if new_body == old_body {
        return pull_comment_redirect(
            &owner,
            &repo,
            pull_number,
            &comment_id,
            Some("comment_unchanged"),
            None,
        );
    }
    let manager = PullRequestManager::new(crate::db::get());
    match manager
        .edit_comment(
            &owner,
            &repo,
            pull_number,
            parsed_id,
            &old_body,
            &new_body,
            &username,
            now_unix(),
        )
        .await
    {
        Ok(true) => pull_comment_redirect(
            &owner,
            &repo,
            pull_number,
            &comment_id,
            Some("comment_edited"),
            None,
        ),
        Ok(false) => render_comment_not_found(),
        Err(error) => {
            warn!(
                "Failed to edit comment {comment_id} on pull request #{pull_number} in {owner}/{repo}: {error}"
            );
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось обновить комментарий",
            )
        }
    }
}

async fn pull_comment_delete_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number, comment_id)): AxumPath<(String, String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some((parsed_id, comment)) = find_pull_comment(&pull, &comment_id) else {
        return render_comment_not_found();
    };
    if !can_edit_pull_comment_for(&owner, &username, &metadata.collaborators, &comment.author).await
    {
        return render_forbidden_comment_delete();
    }
    let pull_number = pull.number;
    let comment_id = comment.id.clone();
    let manager = PullRequestManager::new(crate::db::get());
    match manager
        .delete_comment(&owner, &repo, pull_number, parsed_id, now_unix())
        .await
    {
        Ok(true) => pull_redirect(&owner, &repo, pull_number, Some("comment_deleted"), None),
        Ok(false) => render_comment_not_found(),
        Err(error) => {
            warn!(
                "Failed to delete comment {comment_id} on pull request #{pull_number} in {owner}/{repo}: {error}"
            );
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось удалить комментарий",
            )
        }
    }
}

async fn pull_state_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
    Form(form): Form<IssueStateForm>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_modify_pull_for(&owner, &username, &metadata.collaborators, &pull.author).await {
        return render_forbidden_pull_action();
    }
    if pull.state == PullState::Merged {
        return render_error_page(
            StatusCode::BAD_REQUEST,
            "Pull request уже слит",
            "Merged pull request cannot be reopened or closed",
        );
    }
    let target_state = match form.state.trim() {
        "open" => PullState::Open,
        "closed" => PullState::Closed,
        _ => {
            return render_error_page(
                StatusCode::BAD_REQUEST,
                "Неверное значение",
                "Статус должен быть open или closed",
            );
        }
    };
    let manager = PullRequestManager::new(crate::db::get());
    match manager
        .set_state(
            &owner,
            &repo,
            pull.number,
            target_state,
            &username,
            now_unix(),
        )
        .await
    {
        Ok(true) => pull_redirect(&owner, &repo, pull.number, Some("state"), None),
        Ok(false) => render_pull_not_found(),
        Err(error) => {
            warn!(
                "Failed to update state of pull request #{} in {owner}/{repo}: {error}",
                pull.number
            );
            render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось обновить статус pull request",
            )
        }
    }
}

async fn ensure_pull_merge_source(
    config: &Config,
    owner: &str,
    repo: &str,
    pull: &PullRequest,
) -> Option<Response> {
    if pull.source_owner == owner && pull.source_repo == repo {
        return None;
    }
    let source_path = config
        .general
        .repos_base
        .join(&pull.source_owner)
        .join(&pull.source_repo);
    if !source_path.is_dir() {
        return Some(pull_redirect(
            owner,
            repo,
            pull.number,
            None,
            Some("Исходный репозиторий pull request не найден"),
        ));
    }
    match same_fork_network(&pull.source_owner, &pull.source_repo, owner, repo).await {
        Ok(true) => None,
        Ok(false) => Some(pull_redirect(
            owner,
            repo,
            pull.number,
            None,
            Some("Исходный и целевой репозитории не входят в одну сеть форков"),
        )),
        Err(error) => {
            warn!(
                "Failed to check fork network for pull request #{} in {owner}/{repo}: {error}",
                pull.number
            );
            Some(render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось проверить сеть форков",
            ))
        }
    }
}

fn merge_pull_into_repository(
    config: &Config,
    repo_path: &std::path::Path,
    pull: &PullRequest,
    same_repo: bool,
    username: &str,
    commit_message: &str,
    now: i64,
) -> Result<String, crate::git::pull_merge::MergeError> {
    if same_repo {
        return crate::git::pull_merge::merge_branches(
            repo_path,
            &pull.source_branch,
            &pull.target_branch,
            username,
            commit_message,
            now,
        );
    }
    let source_path = config
        .general
        .repos_base
        .join(&pull.source_owner)
        .join(&pull.source_repo);
    let Some(source_id) = crate::git::fork::branch_commit_id(&source_path, &pull.source_branch)
        .map_err(|error| crate::git::pull_merge::MergeError::Git(error.to_string()))?
    else {
        return Err(crate::git::pull_merge::MergeError::SourceBranchNotFound);
    };
    crate::git::fork::ensure_object_present(&source_path, repo_path, source_id)
        .map_err(|error| crate::git::pull_merge::MergeError::Git(error.to_string()))?;
    crate::git::pull_merge::merge_commit_into_branch(
        repo_path,
        &source_id.to_string(),
        &format!(
            "{}/{}:{}",
            pull.source_owner, pull.source_repo, pull.source_branch
        ),
        &pull.target_branch,
        username,
        commit_message,
        now,
    )
}

async fn pull_merge_submit(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo, number)): AxumPath<(String, String, String)>,
    State(config): State<Config>,
) -> Response {
    let (metadata, pull) =
        match load_pull_for_read(&config, &owner, &repo, Some(&username), &number).await {
            Ok(value) => value,
            Err(response) => return response,
        };
    if !can_merge_pull_for(&owner, &username).await {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "You cannot merge this pull request",
        );
    }
    if pull.state != PullState::Open {
        return render_error_page(
            StatusCode::BAD_REQUEST,
            "Pull request не открыт",
            "Only open pull requests can be merged",
        );
    }
    if metadata.mirror.is_some() {
        return render_error_page(
            StatusCode::FORBIDDEN,
            "Зеркало только для чтения",
            "Mirror repositories cannot merge pull requests",
        );
    }

    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    let same_repo = pull.source_owner == owner && pull.source_repo == repo;
    let _guard = mirror::MIRROR_LOCK.lock().await;
    if let Some(response) = ensure_pull_merge_source(&config, &owner, &repo, &pull).await {
        return response;
    }
    let now = now_unix();
    let mut commit_message = format!("Merge pull request #{}: {}\n", pull.number, pull.title);
    let body = pull.body.trim();
    if !body.is_empty() {
        let _ = write!(commit_message, "\n{body}\n");
    }
    let merge_result = merge_pull_into_repository(
        &config,
        &repo_path,
        &pull,
        same_repo,
        &username,
        &commit_message,
        now,
    );
    match merge_result {
        Ok(merge_commit) => {
            let manager = PullRequestManager::new(crate::db::get());
            match manager
                .mark_merged(&owner, &repo, pull.number, &username, &merge_commit, now)
                .await
            {
                Ok(true) => pull_redirect(&owner, &repo, pull.number, Some("merged"), None),
                Ok(false) => render_pull_not_found(),
                Err(error) => {
                    warn!(
                        "Merged pull request #{} in {owner}/{repo} but failed to update status: {error}",
                        pull.number
                    );
                    render_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Ошибка сервера",
                        "Ветка слита, но не удалось сохранить статус pull request",
                    )
                }
            }
        }
        Err(error) => {
            let message = match error {
                crate::git::pull_merge::MergeError::Conflict => {
                    "Конфликт слияния: изменения не применены".to_string()
                }
                other => format!("Не удалось слить pull request: {other}"),
            };
            pull_redirect(&owner, &repo, pull.number, None, Some(&message))
        }
    }
}

// -------------------- Страница настроек репозитория --------------------

// TODO: добавить переименование репозитория и управление коллабораторами
// через HTML-формы.
// Сейчас со страницы настроек работают видимость, зеркало и удаление.

#[derive(Deserialize, Default)]
struct SettingsQuery {
    saved: Option<String>,
    err: Option<String>,
    branches: Option<String>,
}

#[derive(Deserialize)]
struct VisibilityForm {
    visibility: String,
}

#[derive(Deserialize)]
struct RepoActionForm {
    action: String,
    enabled: String,
}

#[derive(Deserialize)]
struct DefaultBranchForm {
    branch: String,
}

#[derive(Deserialize)]
struct MirrorForm {
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    interval_minutes: Option<String>,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    sync_all_branches: Option<String>,
}

#[derive(Deserialize)]
struct MirrorBranchForm {
    branch: String,
}

fn settings_message(saved: Option<&str>) -> Option<String> {
    match saved {
        Some("visibility") => Some("Видимость репозитория обновлена".to_string()),
        Some("issues-enabled") => Some("Issues включены".to_string()),
        Some("issues-disabled") => Some("Issues отключены".to_string()),
        Some("default-branch") => Some("Ветка по умолчанию обновлена".to_string()),
        Some("mirror") => Some("Настройки зеркала сохранены".to_string()),
        Some("mirror-deleted") => Some("Зеркало отключено".to_string()),
        Some("mirror-synced") => Some("Синхронизация завершена".to_string()),
        Some("branch-added") => {
            Some("Ветка добавлена; синхронизация всех веток отключена".to_string())
        }
        Some("branch-removed") => Some("Ветка удалена из синхронизации".to_string()),
        _ => None,
    }
}

struct UpstreamBranchesState {
    branches: Vec<UpstreamBranchView>,
    loaded: bool,
    error: Option<String>,
}

async fn load_upstream_branches(
    repo_path: &std::path::Path,
    mirror: Option<&MirrorConfig>,
    requested: bool,
) -> UpstreamBranchesState {
    let mut state = UpstreamBranchesState {
        branches: Vec::new(),
        loaded: false,
        error: None,
    };
    if !requested {
        return state;
    }
    let Some(mirror) = mirror else {
        state.error = Some("Сначала сохраните настройки зеркала".to_string());
        return state;
    };
    match mirror::list_upstream_branches(repo_path.to_path_buf(), mirror.clone()).await {
        Ok(names) => {
            state.loaded = true;
            state.branches = names
                .into_iter()
                .map(|name| {
                    let is_selected =
                        mirror.sync_all_branches || mirror.branches.iter().any(|b| b == &name);
                    UpstreamBranchView { name, is_selected }
                })
                .collect();
        }
        Err(error) => {
            state.error = Some(format!("Не удалось получить ветки upstream: {error:#}"));
        }
    }
    state
}

async fn repository_transfer_targets(owner: &str) -> Vec<String> {
    let db = crate::db::get();
    let mut targets: Vec<String> = match User::list_all(&db).await {
        Ok(users) => users
            .into_iter()
            .map(|user| user.username)
            .filter(|name| name != owner && is_valid_username(name) && name != "public")
            .collect(),
        Err(e) => {
            warn!("Failed to list users for repository transfer: {e}");
            Vec::new()
        }
    };
    match OrganizationManager::new(db).list_all().await {
        Ok(organizations) => {
            targets.extend(
                organizations
                    .into_iter()
                    .map(|organization| organization.name)
                    .filter(|name| name != owner),
            );
        }
        Err(e) => warn!("Failed to list organizations for repository transfer: {e}"),
    }
    targets.sort();
    targets
}

async fn repo_settings(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Query(query): Query<SettingsQuery>,
    headers: HeaderMap,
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
    let default_branch = crate::git::default_branch::name(&repo_path);
    let branches = crate::git::default_branch::local_branches(&repo_path);
    let ssh_user = username.as_str();
    let authority = request_authority(&headers, &config);
    let now_ts = now_unix();
    let mirror_view = metadata.mirror.as_ref().map(|mirror| MirrorView {
        url: mirror.url.clone(),
        username: mirror.username.clone(),
        enabled: mirror.enabled,
        sync_all_branches: mirror.sync_all_branches,
        branches: mirror.branches.clone(),
        interval_minutes: mirror.interval_minutes,
        last_sync_label: mirror
            .last_sync_at
            .map(|ts| format_updated_label(ts, now_ts)),
        last_result: mirror.last_result.clone(),
        last_error: mirror.last_error.clone(),
    });
    let upstream = load_upstream_branches(
        &repo_path,
        metadata.mirror.as_ref(),
        query.branches.as_deref() == Some("1"),
    )
    .await;
    let message = settings_message(query.saved.as_deref());
    let error = query.err.filter(|message| !message.is_empty());
    let (http_url, ssh_url) = clone_urls(&config, &authority, &owner, &repo, ssh_user);
    let (public_http_url, public_ssh_url) = public_clone_urls(&config, &authority, &owner, &repo);
    let transfer_users = repository_transfer_targets(&owner).await;

    let actions_url = format!("/repo/{owner}/{repo}/settings/actions");
    Html(
        SettingsTemplate {
            avatar_initial: avatar_initial(Some(&username)),
            is_admin: is_admin(&username).await,
            user: username,
            owner,
            repo,
            is_private,
            default_branch,
            branches,
            collaborators: metadata.collaborators,
            transfer_users,
            http_url,
            ssh_url,
            public_http_url,
            public_ssh_url,
            message,
            error,
            mirror: mirror_view,
            upstream_branches: upstream.branches,
            branches_loaded: upstream.loaded,
            branches_error: upstream.error,
            global_mirror_interval: config.mirror.interval_minutes,
            actions: vec![RepoActionView {
                id: "issues".to_string(),
                title: "Issues".to_string(),
                description: "Трекер задач и комментарии. Для зеркал отключено по умолчанию."
                    .to_string(),
                enabled: metadata.issues_enabled,
                action_url: actions_url,
            }],
        }
        .render_or_500(),
    )
    .into_response()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Собирает URL страницы настроек с сообщением или ошибкой.
fn settings_redirect(owner: &str, repo: &str, saved: Option<&str>, err: Option<&str>) -> Response {
    let mut url = format!("/repo/{owner}/{repo}/settings");
    if let Some(saved) = saved {
        url.push_str("?saved=");
        url.push_str(&utf8_percent_encode(saved, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

async fn update_repo_action_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<RepoActionForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }
    if form.action.trim() != "issues" {
        return render_error_page(
            StatusCode::BAD_REQUEST,
            "Неизвестное действие",
            "Unknown repository action",
        );
    }
    let enabled = match form.enabled.trim() {
        "true" => true,
        "false" => false,
        _ => {
            return render_error_page(
                StatusCode::BAD_REQUEST,
                "Неверное значение",
                "Action state must be true or false",
            );
        }
    };
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr
        .set_issues_enabled(&owner, &repo, enabled)
        .await
    {
        Ok(()) => settings_redirect(
            &owner,
            &repo,
            Some(if enabled {
                "issues-enabled"
            } else {
                "issues-disabled"
            }),
            None,
        ),
        Err(e) => {
            warn!("Failed to update actions for {owner}/{repo}: {e}");
            settings_redirect(
                &owner,
                &repo,
                None,
                Some("Не удалось обновить действия репозитория"),
            )
        }
    }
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

async fn set_default_branch_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<DefaultBranchForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }

    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    if !repo_path.is_dir() {
        return render_repo_not_found();
    }

    let branch = form.branch.trim();
    if let Err(message) = crate::git::default_branch::set(&repo_path, branch) {
        return settings_redirect(&owner, &repo, None, Some(&message));
    }

    // Для зеркала запоминаем выбор, чтобы следующая синхронизация не вернула HEAD upstream.
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr.get_metadata(&owner, &repo).await {
        Ok(mut metadata) => {
            if let Some(mirror) = metadata.mirror.as_mut() {
                mirror.head_branch = Some(branch.to_string());
                if let Err(e) = metadata_mgr.set_mirror(&owner, &repo, mirror).await {
                    warn!("Failed to save mirror default branch for {owner}/{repo}: {e}");
                    return settings_redirect(
                        &owner,
                        &repo,
                        None,
                        Some("Не удалось сохранить ветку по умолчанию для зеркала"),
                    );
                }
            }
        }
        Err(e) => {
            warn!("Failed to load metadata for {owner}/{repo}: {e}");
            return settings_redirect(&owner, &repo, None, Some("Не удалось загрузить метаданные"));
        }
    }
    settings_redirect(&owner, &repo, Some("default-branch"), None)
}

// -------------------- Зеркало репозитория --------------------

/// Разбирает необязательный интервал из HTML-формы (пусто — глобальный).
fn parse_mirror_interval(raw: Option<&str>) -> Result<Option<u64>, &'static str> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let minutes = raw
        .parse::<u64>()
        .map_err(|_| "Интервал должен быть целым числом минут")?;
    if minutes == 0 {
        return Err("Интервал должен быть больше нуля");
    }
    Ok(Some(minutes))
}

fn validate_mirror_url(raw: &str) -> Result<String, String> {
    let url = raw.trim().to_string();
    if url.is_empty() {
        return Err("URL upstream обязателен".to_string());
    }
    if url.chars().any(char::is_whitespace) {
        return Err("URL не должен содержать пробелов".to_string());
    }
    if let Err(e) = gix::url::parse(url.as_str()) {
        return Err(format!("Не удалось разобрать URL: {e}"));
    }
    Ok(url)
}

async fn update_mirror_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<MirrorForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }

    let url = match validate_mirror_url(&form.url) {
        Ok(url) => url,
        Err(message) => return settings_redirect(&owner, &repo, None, Some(&message)),
    };
    let interval_minutes = match parse_mirror_interval(form.interval_minutes.as_deref()) {
        Ok(interval) => interval,
        Err(message) => return settings_redirect(&owner, &repo, None, Some(message)),
    };

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let existing = match metadata_mgr.get_metadata(&owner, &repo).await {
        Ok(metadata) => metadata.mirror,
        Err(e) => {
            warn!("Failed to load metadata for {owner}/{repo}: {e}");
            return settings_redirect(&owner, &repo, None, Some("Не удалось загрузить метаданные"));
        }
    };

    // Пустое поле пароля означает «оставить прежний», чтобы не переписывать его каждый раз.
    let password = if form.password.is_empty() {
        existing
            .as_ref()
            .map_or_else(String::new, |mirror| mirror.password.clone())
    } else {
        form.password.clone()
    };

    let mirror = MirrorConfig {
        url,
        username: form.username.trim().to_string(),
        password,
        enabled: form.enabled.is_some(),
        sync_all_branches: form.sync_all_branches.is_some(),
        branches: existing
            .as_ref()
            .map_or_else(Vec::new, |mirror| mirror.branches.clone()),
        head_branch: existing
            .as_ref()
            .and_then(|mirror| mirror.head_branch.clone()),
        interval_minutes,
        last_sync_at: existing.as_ref().and_then(|mirror| mirror.last_sync_at),
        last_result: existing
            .as_ref()
            .and_then(|mirror| mirror.last_result.clone()),
        last_error: existing
            .as_ref()
            .and_then(|mirror| mirror.last_error.clone()),
    };

    match metadata_mgr.set_mirror(&owner, &repo, &mirror).await {
        Ok(()) => settings_redirect(&owner, &repo, Some("mirror"), None),
        Err(e) => {
            warn!("Failed to save mirror for {owner}/{repo}: {e}");
            settings_redirect(
                &owner,
                &repo,
                None,
                Some("Не удалось сохранить настройки зеркала"),
            )
        }
    }
}

async fn delete_mirror_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    match metadata_mgr.remove_mirror(&owner, &repo).await {
        Ok(()) => settings_redirect(&owner, &repo, Some("mirror-deleted"), None),
        Err(e) => {
            warn!("Failed to remove mirror for {owner}/{repo}: {e}");
            settings_redirect(&owner, &repo, None, Some("Не удалось отключить зеркало"))
        }
    }
}

async fn sync_mirror_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }

    match mirror::sync_now(&config.general.repos_base, &owner, &repo).await {
        Ok(_) => settings_redirect(&owner, &repo, Some("mirror-synced"), None),
        Err(e) => settings_redirect(&owner, &repo, None, Some(&format!("{e:#}"))),
    }
}

async fn add_mirror_branch_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<MirrorBranchForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }
    let branch = match mirror::normalize_branch_name(&form.branch) {
        Ok(branch) => branch,
        Err(message) => return settings_redirect(&owner, &repo, None, Some(message)),
    };
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let metadata = match metadata_mgr.get_metadata(&owner, &repo).await {
        Ok(metadata) => metadata,
        Err(e) => {
            warn!("Failed to load metadata for {owner}/{repo}: {e}");
            return settings_redirect(&owner, &repo, None, Some("Не удалось загрузить метаданные"));
        }
    };
    let Some(mut mirror) = metadata.mirror else {
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Сначала сохраните настройки зеркала"),
        );
    };
    if !mirror.branches.iter().any(|existing| existing == &branch) {
        mirror.branches.push(branch);
        mirror.branches.sort();
    }
    mirror.sync_all_branches = false;
    match metadata_mgr.set_mirror(&owner, &repo, &mirror).await {
        Ok(()) => settings_redirect(&owner, &repo, Some("branch-added"), None),
        Err(e) => {
            warn!("Failed to save mirror branches for {owner}/{repo}: {e}");
            settings_redirect(
                &owner,
                &repo,
                None,
                Some("Не удалось сохранить список веток"),
            )
        }
    }
}

async fn remove_mirror_branch_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<MirrorBranchForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }
    let branch = form.branch.trim();
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let metadata = match metadata_mgr.get_metadata(&owner, &repo).await {
        Ok(metadata) => metadata,
        Err(e) => {
            warn!("Failed to load metadata for {owner}/{repo}: {e}");
            return settings_redirect(&owner, &repo, None, Some("Не удалось загрузить метаданные"));
        }
    };
    let Some(mut mirror) = metadata.mirror else {
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Сначала сохраните настройки зеркала"),
        );
    };
    mirror.branches.retain(|existing| existing != branch);
    if mirror.head_branch.as_deref() == Some(branch) {
        mirror.head_branch = None;
    }
    match metadata_mgr.set_mirror(&owner, &repo, &mirror).await {
        Ok(()) => settings_redirect(&owner, &repo, Some("branch-removed"), None),
        Err(e) => {
            warn!("Failed to save mirror branches for {owner}/{repo}: {e}");
            settings_redirect(
                &owner,
                &repo,
                None,
                Some("Не удалось сохранить список веток"),
            )
        }
    }
}

// -------------------- Перенос репозитория --------------------

#[derive(Deserialize)]
struct TransferRepoForm {
    new_owner: String,
}

fn dashboard_redirect_with_message(message: &str) -> Response {
    let url = format!("/?msg={}", utf8_percent_encode(message, NON_ALPHANUMERIC));
    Redirect::to(&url).into_response()
}

async fn validate_transfer_target(
    owner: &str,
    repo: &str,
    new_owner: &str,
) -> Result<String, Response> {
    if !is_valid_username(new_owner) || new_owner == "public" {
        return Err(settings_redirect(
            owner,
            repo,
            None,
            Some("Недопустимое имя нового владельца"),
        ));
    }
    match resolve_owner_name(&crate::db::get(), new_owner).await {
        Ok(Some((resolved, _))) => {
            if resolved == owner {
                Err(settings_redirect(
                    owner,
                    repo,
                    None,
                    Some("Репозиторий уже принадлежит этому владельцу"),
                ))
            } else {
                Ok(resolved)
            }
        }
        Ok(None) => Err(settings_redirect(
            owner,
            repo,
            None,
            Some("Владелец не найден"),
        )),
        Err(e) => {
            warn!("Failed to load transfer target owner '{new_owner}': {e}");
            Err(settings_redirect(
                owner,
                repo,
                None,
                Some("Не удалось проверить владельца"),
            ))
        }
    }
}

async fn ensure_transfer_destination_free(
    config: &Config,
    metadata_mgr: &RepositoryMetadataManager,
    owner: &str,
    repo: &str,
    new_owner: &str,
) -> Option<Response> {
    if repo_exists(config, new_owner, repo) {
        return Some(settings_redirect(
            owner,
            repo,
            None,
            Some("У нового владельца уже есть репозиторий с таким именем"),
        ));
    }
    match metadata_mgr.has_metadata(new_owner, repo).await {
        Ok(false) => None,
        Ok(true) => Some(settings_redirect(
            owner,
            repo,
            None,
            Some("У нового владельца уже есть репозиторий с таким именем"),
        )),
        Err(e) => {
            warn!("Failed to check metadata for {new_owner}/{repo}: {e}");
            Some(settings_redirect(
                owner,
                repo,
                None,
                Some("Не удалось проверить метаданные нового владельца"),
            ))
        }
    }
}

fn rollback_repository_move(moved_path: &std::path::Path, old_path: &std::path::Path) {
    let rollback_result = old_path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::rename(moved_path, old_path));
    if let Err(error) = rollback_result {
        warn!(
            path = %moved_path.display(),
            "Failed to roll back moved repository directory: {error}"
        );
        return;
    }
    if let Some(new_parent) = moved_path.parent()
        && let Err(error) = std::fs::remove_dir(new_parent)
        && error.kind() != std::io::ErrorKind::NotFound
        && error.kind() != std::io::ErrorKind::DirectoryNotEmpty
    {
        warn!(
            path = %new_parent.display(),
            "Failed to remove empty owner directory after rollback: {error}"
        );
    }
}

#[allow(clippy::too_many_lines)]
async fn transfer_repo_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<TransferRepoForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }
    let new_owner = form.new_owner.trim();
    let new_owner = match validate_transfer_target(&owner, &repo, new_owner).await {
        Ok(new_owner) => new_owner,
        Err(response) => return response,
    };

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    // Зеркало могло бы синхронизироваться по старому пути прямо во время переноса.
    let _guard = mirror::MIRROR_LOCK.lock().await;
    if let Some(response) =
        ensure_transfer_destination_free(&config, &metadata_mgr, &owner, &repo, &new_owner).await
    {
        return response;
    }

    let moved_path = match crate::git::transfer::move_repository(
        &config.general.repos_base,
        &owner,
        &repo,
        &new_owner,
    ) {
        Ok(path) => path,
        Err(e) => {
            warn!("Failed to move repository {owner}/{repo} to {new_owner}: {e}");
            return settings_redirect(
                &owner,
                &repo,
                None,
                Some(&format!("Не удалось перенести репозиторий: {e}")),
            );
        }
    };

    if let Err(e) = metadata_mgr
        .transfer_repository(&owner, &repo, &new_owner)
        .await
    {
        warn!(
            "Failed to transfer metadata for {owner}/{repo} to {new_owner}: {e}; rolling back directory move"
        );
        let old_path = config.general.repos_base.join(&owner).join(&repo);
        rollback_repository_move(&moved_path, &old_path);
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Не удалось перенести метаданные репозитория"),
        );
    }

    let issues_mgr = IssueManager::new(crate::db::get());
    if let Err(e) = issues_mgr
        .transfer_repository(&owner, &repo, &new_owner)
        .await
    {
        warn!(
            "Failed to transfer issues for {owner}/{repo} to {new_owner}: {e}; rolling back metadata and directory move"
        );
        if let Err(rollback_error) = issues_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back issues transfer for {owner}/{repo}: {rollback_error}");
        }
        if let Err(rollback_error) = metadata_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back metadata transfer for {owner}/{repo}: {rollback_error}");
        }
        let old_path = config.general.repos_base.join(&owner).join(&repo);
        rollback_repository_move(&moved_path, &old_path);
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Не удалось перенести issues репозитория"),
        );
    }

    let pulls_mgr = PullRequestManager::new(crate::db::get());
    if let Err(e) = pulls_mgr
        .transfer_repository(&owner, &repo, &new_owner)
        .await
    {
        warn!(
            "Failed to transfer pull requests for {owner}/{repo} to {new_owner}: {e}; rolling back issues, metadata and directory move"
        );
        if let Err(rollback_error) = pulls_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!(
                "Failed to roll back pull requests transfer for {owner}/{repo}: {rollback_error}"
            );
        }
        if let Err(rollback_error) = issues_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back issues transfer for {owner}/{repo}: {rollback_error}");
        }
        if let Err(rollback_error) = metadata_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back metadata transfer for {owner}/{repo}: {rollback_error}");
        }
        let old_path = config.general.repos_base.join(&owner).join(&repo);
        rollback_repository_move(&moved_path, &old_path);
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Не удалось перенести pull requests репозитория"),
        );
    }

    if let Err(e) = metadata_mgr
        .update_fork_origins(&owner, &repo, &new_owner)
        .await
    {
        warn!("Failed to update fork origins for {owner}/{repo} -> {new_owner}: {e}; rolling back");
        if let Err(rollback_error) = metadata_mgr
            .update_fork_origins(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back fork origins for {owner}/{repo}: {rollback_error}");
        }
        if let Err(rollback_error) = pulls_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!(
                "Failed to roll back pull requests transfer for {owner}/{repo}: {rollback_error}"
            );
        }
        if let Err(rollback_error) = issues_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back issues transfer for {owner}/{repo}: {rollback_error}");
        }
        if let Err(rollback_error) = metadata_mgr
            .transfer_repository(&new_owner, &repo, &owner)
            .await
        {
            warn!("Failed to roll back metadata transfer for {owner}/{repo}: {rollback_error}");
        }
        let old_path = config.general.repos_base.join(&owner).join(&repo);
        rollback_repository_move(&moved_path, &old_path);
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Не удалось обновить ссылки форков репозитория"),
        );
    }

    let message = format!("Репозиторий {owner}/{repo} перенесён пользователю {new_owner}");
    info!("{message}");
    dashboard_redirect_with_message(&message)
}

// -------------------- Удаление репозитория --------------------

async fn delete_repo_form(
    AuthUser(username): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
    Form(form): Form<DeleteRepoForm>,
) -> Response {
    if let Err(error) = check_repo_manage_access(&config, &owner, &repo, &username).await {
        return render_access_error(error);
    }
    if form.confirm.trim() != format!("{owner}/{repo}") {
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Для удаления введите полное имя репозитория"),
        );
    }

    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    if !repo_path.is_dir() {
        return render_repo_not_found();
    }

    let _guard = mirror::MIRROR_LOCK.lock().await;
    if let Err(e) = std::fs::remove_dir_all(&repo_path) {
        warn!("Failed to delete repository {owner}/{repo}: {e}");
        return settings_redirect(
            &owner,
            &repo,
            None,
            Some("Не удалось удалить каталог репозитория"),
        );
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    if let Err(e) = metadata_mgr.delete_metadata(&owner, &repo).await {
        warn!("Failed to delete metadata for {owner}/{repo}: {e}");
    }
    if let Err(e) = metadata_mgr.detach_forks(&owner, &repo).await {
        warn!("Failed to detach forks of {owner}/{repo}: {e}");
    }
    let issues_mgr = IssueManager::new(crate::db::get());
    if let Err(e) = issues_mgr.delete_for_repo(&owner, &repo).await {
        warn!("Failed to delete issues for {owner}/{repo}: {e}");
    }
    let pulls_mgr = PullRequestManager::new(crate::db::get());
    if let Err(e) = pulls_mgr.delete_for_repo(&owner, &repo).await {
        warn!("Failed to delete pull requests for {owner}/{repo}: {e}");
    }

    Redirect::to("/").into_response()
}

#[derive(Deserialize)]
struct DeleteRepoForm {
    confirm: String,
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
    let db = crate::db::get();
    if is_owner_manager(&db, owner, username).await {
        return Ok(());
    }
    // Администратор управляет любым репозиторием.
    if is_admin(username).await {
        return Ok(());
    }

    let metadata_mgr = RepositoryMetadataManager::new(db);
    match metadata_mgr.get_metadata(owner, repo).await {
        Ok(metadata) => {
            let is_hidden_private = metadata.visibility == Visibility::Private
                && !metadata_mgr
                    .metadata_access_allowed(&metadata, owner, Some(username))
                    .await;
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

// -------------------- Настройки пользователя --------------------

#[derive(Deserialize, Default)]
struct UserSettingsQuery {
    msg: Option<String>,
    err: Option<String>,
}

/// Маршруты управления SSH/GPG-ключами пользователя и админом.
fn user_key_routes() -> Router<Config> {
    Router::new()
        .route("/settings/keys", post(user_add_key))
        .route("/settings/keys/delete", post(user_remove_key))
        .route("/settings/gpg-keys", post(user_add_gpg_key))
        .route("/settings/gpg-keys/delete", post(user_remove_gpg_key))
        .route("/admin/users/{username}/gpg-keys", post(admin_add_gpg_key))
        .route(
            "/admin/users/{username}/gpg-keys/delete",
            post(admin_remove_gpg_key),
        )
}

fn user_settings_redirect(msg: Option<&str>, err: Option<&str>) -> Response {
    let mut url = String::from("/settings");
    if let Some(msg) = msg {
        url.push_str("?msg=");
        url.push_str(&utf8_percent_encode(msg, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

async fn user_settings_page(
    AuthUser(username): AuthUser,
    Query(query): Query<UserSettingsQuery>,
) -> Response {
    let db = crate::db::get();
    let user = match User::load(&db, &username).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return render_error_page(
                StatusCode::NOT_FOUND,
                "Пользователь не найден",
                "User not found",
            );
        }
        Err(e) => {
            warn!("Failed to load user '{username}': {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить пользователя",
            );
        }
    };

    Html(
        UserSettingsTemplate {
            avatar_initial: avatar_initial(Some(&username)),
            is_admin: user.is_admin,
            public_keys: user.public_keys,
            gpg_keys: gpg_key_views(&user.gpg_keys),
            user: username,
            message: query.msg.filter(|message| !message.is_empty()),
            error: query.err.filter(|error| !error.is_empty()),
        }
        .render_or_500(),
    )
    .into_response()
}

fn gpg_key_views(keys: &[String]) -> Vec<GpgKeyInfo> {
    keys.iter()
        .filter_map(|raw| match parse_public_key(raw) {
            Ok(parsed) => Some(parsed.info),
            Err(e) => {
                warn!("Skipping unreadable stored GPG key: {e}");
                None
            }
        })
        .collect()
}

#[derive(Deserialize)]
struct ChangePasswordForm {
    old: String,
    new: String,
    confirm: String,
}

async fn user_change_password(
    AuthUser(username): AuthUser,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let db = crate::db::get();
    let user = match User::load(&db, &username).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return user_settings_redirect(None, Some("Пользователь не найден"));
        }
        Err(e) => {
            warn!("Failed to load user '{username}': {e}");
            return user_settings_redirect(None, Some("Не удалось проверить пользователя"));
        }
    };
    if !User::verify_password(Some(&user), &form.old) {
        return user_settings_redirect(None, Some("Неверный текущий пароль"));
    }
    if form.new.len() < 8 {
        return user_settings_redirect(None, Some("Пароль должен быть не короче 8 символов"));
    }
    if form.new != form.confirm {
        return user_settings_redirect(None, Some("Новый пароль и подтверждение не совпадают"));
    }

    match User::set_password(&db, &username, &form.new).await {
        Ok(()) => user_settings_redirect(Some("Пароль обновлён"), None),
        Err(e) => {
            warn!("Failed to change password for '{username}': {e}");
            user_settings_redirect(None, Some("Не удалось обновить пароль"))
        }
    }
}

async fn user_add_key(AuthUser(username): AuthUser, Form(form): Form<PublicKeyForm>) -> Response {
    let public_key = match russh::keys::PublicKey::from_openssh(form.public_key.trim()) {
        Ok(key) => key,
        Err(e) => return user_settings_redirect(None, Some(&format!("Неверный SSH-ключ: {e}"))),
    };
    let Some(public_key) = public_key.to_openssh().ok() else {
        return user_settings_redirect(None, Some("Не удалось преобразовать SSH-ключ"));
    };

    match User::add_public_key(&crate::db::get(), &username, &public_key).await {
        Ok(()) => user_settings_redirect(Some("SSH-ключ добавлен"), None),
        Err(e) => {
            warn!("Failed to add SSH key for '{username}': {e}");
            user_settings_redirect(None, Some("Не удалось добавить SSH-ключ"))
        }
    }
}

async fn user_remove_key(
    AuthUser(username): AuthUser,
    Form(form): Form<PublicKeyForm>,
) -> Response {
    match User::remove_public_key(&crate::db::get(), &username, form.public_key.trim()).await {
        Ok(()) => user_settings_redirect(Some("SSH-ключ удалён"), None),
        Err(e) => {
            warn!("Failed to remove SSH key for '{username}': {e}");
            user_settings_redirect(None, Some("Не удалось удалить SSH-ключ"))
        }
    }
}

#[derive(Deserialize)]
struct GpgKeyForm {
    gpg_key: String,
}

#[derive(Deserialize)]
struct GpgKeyFingerprintForm {
    fingerprint: String,
}

async fn user_add_gpg_key(AuthUser(username): AuthUser, Form(form): Form<GpgKeyForm>) -> Response {
    let parsed = match parse_public_key(&form.gpg_key) {
        Ok(parsed) => parsed,
        Err(e) => return user_settings_redirect(None, Some(&format!("Неверный GPG-ключ: {e}"))),
    };
    match User::add_gpg_key(&crate::db::get(), &username, &parsed.armored).await {
        Ok(true) => user_settings_redirect(Some("GPG-ключ добавлен"), None),
        Ok(false) => user_settings_redirect(None, Some("Этот GPG-ключ уже добавлен")),
        Err(e) => {
            warn!("Failed to add GPG key for '{username}': {e}");
            user_settings_redirect(None, Some("Не удалось добавить GPG-ключ"))
        }
    }
}

async fn user_remove_gpg_key(
    AuthUser(username): AuthUser,
    Form(form): Form<GpgKeyFingerprintForm>,
) -> Response {
    match User::remove_gpg_key(&crate::db::get(), &username, &form.fingerprint).await {
        Ok(true) => user_settings_redirect(Some("GPG-ключ удалён"), None),
        Ok(false) => user_settings_redirect(None, Some("GPG-ключ не найден")),
        Err(e) => {
            warn!("Failed to remove GPG key for '{username}': {e}");
            user_settings_redirect(None, Some("Не удалось удалить GPG-ключ"))
        }
    }
}

// -------------------- Админ-панель --------------------

#[derive(Deserialize, Default)]
struct AdminQuery {
    msg: Option<String>,
    err: Option<String>,
}

async fn require_admin(username: &str) -> Result<(), Response> {
    if is_admin(username).await {
        Ok(())
    } else {
        Err(render_error_page(
            StatusCode::FORBIDDEN,
            "Доступ запрещён",
            "Administrator rights required",
        ))
    }
}

/// Редирект на /admin с сообщением или ошибкой в query-параметре.
fn admin_redirect(msg: Option<&str>, err: Option<&str>) -> Response {
    let mut url = String::from("/admin");
    if let Some(msg) = msg {
        url.push_str("?msg=");
        url.push_str(&utf8_percent_encode(msg, NON_ALPHANUMERIC).to_string());
    } else if let Some(err) = err {
        let trimmed: String = err.chars().take(300).collect();
        url.push_str("?err=");
        url.push_str(&utf8_percent_encode(&trimmed, NON_ALPHANUMERIC).to_string());
    }
    Redirect::to(&url).into_response()
}

async fn admin_page(
    AuthUser(username): AuthUser,
    State(config): State<Config>,
    Query(query): Query<AdminQuery>,
) -> Response {
    if let Err(response) = require_admin(&username).await {
        return response;
    }

    let db = crate::db::get();
    let users = match User::list_all(&db).await {
        Ok(users) => users,
        Err(e) => {
            warn!("Failed to list users: {e}");
            return render_error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Ошибка сервера",
                "Не удалось загрузить список пользователей",
            );
        }
    };

    let organizations_raw = match OrganizationManager::new(db.clone()).list_all().await {
        Ok(organizations) => organizations,
        Err(e) => {
            warn!("Failed to list organizations: {e}");
            Vec::new()
        }
    };
    let all_repos = scan_repos(&config.general.repos_base);
    let metadata_mgr = RepositoryMetadataManager::new(db.clone());
    let now_ts = now_unix();
    let mut repos = Vec::new();
    for info in &all_repos {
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
        let mirror = metadata.mirror.as_ref();
        repos.push(AdminRepoView {
            owner: info.owner.clone(),
            repo: info.repo.clone(),
            path: format!("{}/{}", info.owner, info.repo),
            is_private: metadata.visibility == Visibility::Private,
            has_mirror: mirror.is_some(),
            mirror_enabled: mirror.is_some_and(|mirror| mirror.enabled),
            mirror_url: mirror.map(|mirror| mirror.url.clone()),
            mirror_interval: mirror.and_then(|mirror| mirror.interval_minutes),
            mirror_last_sync: mirror
                .and_then(|mirror| mirror.last_sync_at)
                .map(|ts| format_updated_label(ts, now_ts)),
            mirror_result: mirror.and_then(|mirror| mirror.last_result.clone()),
            mirror_error: mirror.and_then(|mirror| mirror.last_error.clone()),
        });
    }
    repos.sort_by(|a, b| a.path.cmp(&b.path));

    let mut owners: Vec<String> = users.iter().map(|user| user.username.clone()).collect();
    let mut organizations = Vec::new();
    for organization in organizations_raw {
        let repo_count = all_repos
            .iter()
            .filter(|repo| repo.owner == organization.name)
            .count();
        owners.push(organization.name.clone());
        organizations.push(AdminOrgView {
            name: organization.name,
            display_name: organization.display_name,
            description: organization.description,
            member_count: organization.members.len(),
            repo_count,
        });
    }
    owners.sort();

    let users = users
        .into_iter()
        .map(|user| AdminUserView {
            is_self: user.username == username,
            gpg_keys: gpg_key_views(&user.gpg_keys),
            username: user.username,
            is_admin: user.is_admin,
            public_keys: user.public_keys,
        })
        .collect();

    Html(
        AdminTemplate {
            user: username.clone(),
            avatar_initial: avatar_initial(Some(&username)),
            users,
            repos,
            organizations,
            owners,
            mirror_interval: config.mirror.interval_minutes,
            message: query.msg.filter(|message| !message.is_empty()),
            error: query.err.filter(|error| !error.is_empty()),
        }
        .render_or_500(),
    )
    .into_response()
}

#[derive(Deserialize)]
struct CreateUserForm {
    username: String,
    password: String,
    #[serde(default)]
    admin: Option<String>,
}

async fn admin_create_user(
    AuthUser(admin): AuthUser,
    Form(form): Form<CreateUserForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let username = form.username.trim();
    if let Err(message) = validate_username(username) {
        return admin_redirect(None, Some(message));
    }
    if form.password.len() < 8 {
        return admin_redirect(None, Some("Пароль должен быть не короче 8 символов"));
    }

    let db = crate::db::get();
    match find_owner_conflict(&db, username).await {
        Ok(Some(conflict)) => return admin_redirect(None, Some(conflict.message())),
        Ok(None) => {}
        Err(e) => {
            warn!("Failed to check user '{username}': {e}");
            return admin_redirect(None, Some("Не удалось проверить пользователя"));
        }
    }

    match User::create_with_role(&db, username, &form.password, form.admin.is_some()).await {
        Ok(_) => admin_redirect(Some(&format!("Пользователь {username} создан")), None),
        Err(e) => {
            warn!("Failed to create user '{username}': {e}");
            admin_redirect(None, Some("Не удалось создать пользователя"))
        }
    }
}

#[derive(Deserialize)]
struct PasswordForm {
    password: String,
}

async fn admin_reset_password(
    AuthUser(admin): AuthUser,
    AxumPath(username): AxumPath<String>,
    Form(form): Form<PasswordForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    if form.password.len() < 8 {
        return admin_redirect(None, Some("Пароль должен быть не короче 8 символов"));
    }

    match User::set_password(&crate::db::get(), &username, &form.password).await {
        Ok(()) => admin_redirect(
            Some(&format!("Пароль пользователя {username} обновлён")),
            None,
        ),
        Err(e) => {
            warn!("Failed to reset password for '{username}': {e}");
            admin_redirect(None, Some("Не удалось обновить пароль"))
        }
    }
}

#[derive(Deserialize)]
struct ToggleAdminForm {
    admin: String,
}

async fn admin_toggle_admin(
    AuthUser(admin): AuthUser,
    AxumPath(username): AxumPath<String>,
    Form(form): Form<ToggleAdminForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let grant = form.admin == "on";
    if !grant && username == admin {
        return admin_redirect(None, Some("Нельзя снять права администратора с себя"));
    }

    match User::set_admin(&crate::db::get(), &username, grant).await {
        Ok(()) => {
            let action = if grant {
                "назначен"
            } else {
                "снят"
            };
            admin_redirect(
                Some(&format!("Пользователь {username} {action} администратором")),
                None,
            )
        }
        Err(e) => {
            warn!("Failed to set admin flag for '{username}': {e}");
            admin_redirect(None, Some("Не удалось изменить права пользователя"))
        }
    }
}

#[derive(Deserialize)]
struct PublicKeyForm {
    public_key: String,
}

async fn admin_add_key(
    AuthUser(admin): AuthUser,
    AxumPath(username): AxumPath<String>,
    Form(form): Form<PublicKeyForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let public_key = match russh::keys::PublicKey::from_openssh(form.public_key.trim()) {
        Ok(key) => key,
        Err(e) => return admin_redirect(None, Some(&format!("Неверный SSH-ключ: {e}"))),
    };
    let Some(public_key) = public_key.to_openssh().ok() else {
        return admin_redirect(None, Some("Не удалось преобразовать SSH-ключ"));
    };

    match User::add_public_key(&crate::db::get(), &username, &public_key).await {
        Ok(()) => admin_redirect(
            Some(&format!("Ключ добавлен пользователю {username}")),
            None,
        ),
        Err(e) => {
            warn!("Failed to add SSH key for '{username}': {e}");
            admin_redirect(None, Some("Не удалось добавить SSH-ключ"))
        }
    }
}

async fn admin_remove_key(
    AuthUser(admin): AuthUser,
    AxumPath(username): AxumPath<String>,
    Form(form): Form<PublicKeyForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }

    match User::remove_public_key(&crate::db::get(), &username, form.public_key.trim()).await {
        Ok(()) => admin_redirect(
            Some(&format!("Ключ удалён у пользователя {username}")),
            None,
        ),
        Err(e) => {
            warn!("Failed to remove SSH key for '{username}': {e}");
            admin_redirect(None, Some("Не удалось удалить SSH-ключ"))
        }
    }
}

async fn admin_add_gpg_key(
    AuthUser(admin): AuthUser,
    AxumPath(username): AxumPath<String>,
    Form(form): Form<GpgKeyForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let parsed = match parse_public_key(&form.gpg_key) {
        Ok(parsed) => parsed,
        Err(e) => return admin_redirect(None, Some(&format!("Неверный GPG-ключ: {e}"))),
    };
    match User::add_gpg_key(&crate::db::get(), &username, &parsed.armored).await {
        Ok(true) => admin_redirect(
            Some(&format!("GPG-ключ добавлен пользователю {username}")),
            None,
        ),
        Ok(false) => admin_redirect(None, Some("Этот GPG-ключ уже добавлен")),
        Err(e) => {
            warn!("Failed to add GPG key for '{username}': {e}");
            admin_redirect(None, Some("Не удалось добавить GPG-ключ"))
        }
    }
}

async fn admin_remove_gpg_key(
    AuthUser(admin): AuthUser,
    AxumPath(username): AxumPath<String>,
    Form(form): Form<GpgKeyFingerprintForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    match User::remove_gpg_key(&crate::db::get(), &username, &form.fingerprint).await {
        Ok(true) => admin_redirect(
            Some(&format!("GPG-ключ удалён у пользователя {username}")),
            None,
        ),
        Ok(false) => admin_redirect(None, Some("GPG-ключ не найден")),
        Err(e) => {
            warn!("Failed to remove GPG key for '{username}': {e}");
            admin_redirect(None, Some("Не удалось удалить GPG-ключ"))
        }
    }
}

#[derive(Deserialize)]
struct CreateMirrorRepoForm {
    owner: String,
    repo: String,
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    interval_minutes: Option<String>,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    sync_all_branches: Option<String>,
}

#[derive(Deserialize)]
struct CreateAutoMirrorRepoForm {
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    interval_minutes: Option<String>,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    sync_all_branches: Option<String>,
}

async fn validate_new_mirror_target(owner: &str, repo: &str) -> Result<(String, String), String> {
    let owner = owner.trim();
    if !is_valid_username(owner) || owner == "public" {
        return Err("Недопустимое имя владельца".to_string());
    }
    let repo = repo.trim();
    if !is_valid_repo_name(repo) {
        return Err(
            "Имя репозитория должно содержать только латинские буквы, цифры, '-', '_' и '.'"
                .to_string(),
        );
    }
    match resolve_owner_name(&crate::db::get(), owner).await {
        Ok(Some((resolved, _))) => Ok((resolved, repo.to_string())),
        Ok(None) => Err("Владелец не найден".to_string()),
        Err(e) => {
            warn!("Failed to check mirror owner '{owner}': {e}");
            Err("Не удалось проверить владельца".to_string())
        }
    }
}

fn build_mirror_config(
    url_raw: &str,
    username: &str,
    password: &str,
    interval_minutes_raw: Option<&str>,
    enabled: bool,
    sync_all_branches: bool,
) -> Result<MirrorConfig, String> {
    let url = validate_mirror_url(url_raw)?;
    let interval_minutes = parse_mirror_interval(interval_minutes_raw)?;
    Ok(MirrorConfig {
        url,
        username: username.trim().to_string(),
        password: password.to_string(),
        enabled,
        sync_all_branches,
        branches: Vec::new(),
        head_branch: None,
        interval_minutes,
        last_sync_at: None,
        last_result: None,
        last_error: None,
    })
}

fn build_mirror_config_from_form(form: &CreateMirrorRepoForm) -> Result<MirrorConfig, String> {
    build_mirror_config(
        &form.url,
        &form.username,
        &form.password,
        form.interval_minutes.as_deref(),
        form.enabled.is_some(),
        form.sync_all_branches.is_some(),
    )
}

async fn admin_create_mirror_repo(
    AuthUser(admin): AuthUser,
    State(config): State<Config>,
    Form(form): Form<CreateMirrorRepoForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let (owner, repo) = match validate_new_mirror_target(&form.owner, &form.repo).await {
        Ok(target) => target,
        Err(message) => return admin_redirect(None, Some(&message)),
    };
    let mirror = match build_mirror_config_from_form(&form) {
        Ok(mirror) => mirror,
        Err(message) => return admin_redirect(None, Some(&message)),
    };

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    if repo_exists(&config, &owner, &repo) {
        return admin_redirect(
            None,
            Some(&format!("Репозиторий {owner}/{repo} уже существует")),
        );
    }
    match metadata_mgr.has_metadata(&owner, &repo).await {
        Ok(false) => {}
        Ok(true) => {
            return admin_redirect(
                None,
                Some(&format!("Репозиторий {owner}/{repo} уже существует")),
            );
        }
        Err(e) => {
            warn!("Failed to check metadata for {owner}/{repo}: {e}");
            return admin_redirect(None, Some("Не удалось проверить метаданные репозитория"));
        }
    }

    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    if let Err(e) = create_bare_repo(&repo_path) {
        warn!("Failed to create mirror repository {owner}/{repo}: {e}");
        return admin_redirect(None, Some("Не удалось создать каталог репозитория"));
    }
    if let Err(e) = metadata_mgr.set_mirror(&owner, &repo, &mirror).await {
        warn!("Failed to save mirror settings for {owner}/{repo}: {e}");
        if let Err(error) = std::fs::remove_dir_all(&repo_path) {
            warn!("Failed to clean up {owner}/{repo} after metadata error: {error}");
        }
        let _ = metadata_mgr.delete_metadata(&owner, &repo).await;
        return admin_redirect(None, Some("Не удалось сохранить настройки зеркала"));
    }
    info!(
        "Created mirror repository {owner}/{repo} from {}",
        mirror.url
    );

    match mirror::sync_now(&config.general.repos_base, &owner, &repo).await {
        Ok(summary) => admin_redirect(
            Some(&format!(
                "Зеркало {owner}/{repo} создано и синхронизировано: {summary}"
            )),
            None,
        ),
        Err(e) => admin_redirect(
            None,
            Some(&format!(
                "Зеркало {owner}/{repo} создано, но синхронизация не удалась: {e:#}"
            )),
        ),
    }
}

fn parse_auto_mirror_target(raw_url: &str) -> Result<(String, String), String> {
    let url = validate_mirror_url(raw_url)?;
    let parsed =
        gix::url::parse(url.as_str()).map_err(|e| format!("Не удалось разобрать URL: {e}"))?;
    if !matches!(
        parsed.scheme,
        gix::url::Scheme::Http | gix::url::Scheme::Https
    ) {
        return Err(
            "Автоматическое создание поддерживает только http(s)-URL вида https://хост/пользователь/репозиторий"
                .to_string(),
        );
    }
    if parsed.host.as_deref().is_none_or(str::is_empty) {
        return Err("В URL отсутствует хост".to_string());
    }
    let path = parsed.path_query_fragment().path;
    let path = path
        .to_str()
        .map_err(|_| "Путь URL не является корректным UTF-8".to_string())?;
    let mut segments = path.trim_matches('/').split('/');
    let owner = segments
        .next()
        .filter(|segment| !segment.is_empty())
        .ok_or_else(|| "В URL нет пользователя и репозитория".to_string())?;
    let repo_segment = segments
        .next()
        .filter(|segment| !segment.is_empty())
        .ok_or_else(|| "В URL нет имени репозитория".to_string())?;
    if segments.next().is_some() {
        return Err(
            "URL должен содержать путь ровно из двух сегментов: /пользователь/репозиторий"
                .to_string(),
        );
    }
    let repo = repo_segment
        .strip_suffix(".git")
        .filter(|stripped| !stripped.is_empty())
        .unwrap_or(repo_segment);
    validate_username(owner)
        .map_err(|message| format!("Недопустимый пользователь в URL: {message}"))?;
    if !is_valid_repo_name(repo) {
        return Err(
            "Имя репозитория в URL должно содержать только латинские буквы, цифры, '-', '_' и '.'"
                .to_string(),
        );
    }
    Ok((owner.to_string(), repo.to_string()))
}

const AUTO_USER_PASSWORD_BYTES: usize = 24;

fn generate_auto_user_password() -> Result<String, String> {
    let mut bytes = [0u8; AUTO_USER_PASSWORD_BYTES];
    getrandom::fill(&mut bytes)
        .map_err(|e| format!("Не удалось сгенерировать случайный пароль: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

async fn ensure_auto_mirror_owner(owner: &str) -> Result<Option<String>, String> {
    let db = crate::db::get();
    match resolve_owner_name(&db, owner).await {
        Ok(Some(_)) => Ok(None),
        Ok(None) => {
            match find_owner_conflict(&db, owner).await {
                Ok(Some(conflict)) => return Err(conflict.message().to_string()),
                Ok(None) => {}
                Err(e) => {
                    warn!("Failed to check mirror owner '{owner}': {e}");
                    return Err("Не удалось проверить владельца".to_string());
                }
            }
            let password = generate_auto_user_password()?;
            match User::create_with_role(&db, owner, &password, false).await {
                Ok(_) => {
                    info!("Auto-created user '{owner}' for mirror repository");
                    Ok(Some(password))
                }
                Err(e) => {
                    warn!("Failed to auto-create user '{owner}': {e}");
                    Err("Не удалось создать пользователя-владельца".to_string())
                }
            }
        }
        Err(e) => {
            warn!("Failed to check mirror owner '{owner}': {e}");
            Err("Не удалось проверить владельца".to_string())
        }
    }
}

async fn admin_create_auto_mirror_repo(
    AuthUser(admin): AuthUser,
    State(config): State<Config>,
    Form(form): Form<CreateAutoMirrorRepoForm>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let (owner, repo) = match parse_auto_mirror_target(&form.url) {
        Ok(target) => target,
        Err(message) => return admin_redirect(None, Some(&message)),
    };
    let owner = match resolve_owner_name(&crate::db::get(), &owner).await {
        Ok(Some((resolved, _))) => resolved,
        Ok(None) => owner,
        Err(e) => {
            warn!("Failed to check mirror owner '{owner}': {e}");
            return admin_redirect(None, Some("Не удалось проверить владельца"));
        }
    };
    let mirror = match build_mirror_config(
        &form.url,
        &form.username,
        &form.password,
        form.interval_minutes.as_deref(),
        form.enabled.is_some(),
        form.sync_all_branches.is_some(),
    ) {
        Ok(mirror) => mirror,
        Err(message) => return admin_redirect(None, Some(&message)),
    };

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    if repo_exists(&config, &owner, &repo) {
        return admin_redirect(
            None,
            Some(&format!("Репозиторий {owner}/{repo} уже существует")),
        );
    }
    match metadata_mgr.has_metadata(&owner, &repo).await {
        Ok(false) => {}
        Ok(true) => {
            return admin_redirect(
                None,
                Some(&format!("Репозиторий {owner}/{repo} уже существует")),
            );
        }
        Err(e) => {
            warn!("Failed to check metadata for {owner}/{repo}: {e}");
            return admin_redirect(None, Some("Не удалось проверить метаданные репозитория"));
        }
    }

    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    if let Err(e) = create_bare_repo(&repo_path) {
        warn!("Failed to create mirror repository {owner}/{repo}: {e}");
        return admin_redirect(None, Some("Не удалось создать каталог репозитория"));
    }
    if let Err(e) = metadata_mgr.set_mirror(&owner, &repo, &mirror).await {
        warn!("Failed to save mirror settings for {owner}/{repo}: {e}");
        if let Err(error) = std::fs::remove_dir_all(&repo_path) {
            warn!("Failed to clean up {owner}/{repo} after metadata error: {error}");
        }
        let _ = metadata_mgr.delete_metadata(&owner, &repo).await;
        return admin_redirect(None, Some("Не удалось сохранить настройки зеркала"));
    }
    info!(
        "Created mirror repository {owner}/{repo} from {}",
        mirror.url
    );

    let user_note = match ensure_auto_mirror_owner(&owner).await {
        Ok(Some(password)) => format!("Пользователь {owner} создан, пароль: {password}. "),
        Ok(None) => String::new(),
        Err(message) => {
            if let Err(error) = std::fs::remove_dir_all(&repo_path) {
                warn!("Failed to clean up {owner}/{repo} after user creation error: {error}");
            }
            let _ = metadata_mgr.delete_metadata(&owner, &repo).await;
            return admin_redirect(None, Some(&message));
        }
    };

    match mirror::sync_now(&config.general.repos_base, &owner, &repo).await {
        Ok(summary) => admin_redirect(
            Some(&format!(
                "{user_note}Зеркало {owner}/{repo} создано и синхронизировано: {summary}"
            )),
            None,
        ),
        Err(e) => admin_redirect(
            None,
            Some(&format!(
                "{user_note}Зеркало {owner}/{repo} создано, но синхронизация не удалась: {e:#}"
            )),
        ),
    }
}

async fn admin_delete_repo(
    AuthUser(admin): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }
    let _guard = mirror::MIRROR_LOCK.lock().await;
    if !repo_exists(&config, &owner, &repo) {
        return admin_redirect(None, Some("Репозиторий не найден"));
    }

    let repo_path = config.general.repos_base.join(&owner).join(&repo);
    if let Err(e) = std::fs::remove_dir_all(&repo_path) {
        warn!("Failed to delete repository {owner}/{repo}: {e}");
        return admin_redirect(None, Some("Не удалось удалить каталог репозитория"));
    }

    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    if let Err(e) = metadata_mgr.delete_metadata(&owner, &repo).await {
        warn!("Failed to delete metadata for {owner}/{repo}: {e}");
    }
    if let Err(e) = metadata_mgr.detach_forks(&owner, &repo).await {
        warn!("Failed to detach forks of {owner}/{repo}: {e}");
    }
    let issues_mgr = IssueManager::new(crate::db::get());
    if let Err(e) = issues_mgr.delete_for_repo(&owner, &repo).await {
        warn!("Failed to delete issues for {owner}/{repo}: {e}");
    }
    let pulls_mgr = PullRequestManager::new(crate::db::get());
    if let Err(e) = pulls_mgr.delete_for_repo(&owner, &repo).await {
        warn!("Failed to delete pull requests for {owner}/{repo}: {e}");
    }
    admin_redirect(Some(&format!("Репозиторий {owner}/{repo} удалён")), None)
}

async fn admin_sync_mirror(
    AuthUser(admin): AuthUser,
    AxumPath((owner, repo)): AxumPath<(String, String)>,
    State(config): State<Config>,
) -> Response {
    if let Err(response) = require_admin(&admin).await {
        return response;
    }

    match mirror::sync_now(&config.general.repos_base, &owner, &repo).await {
        Ok(_) => admin_redirect(
            Some(&format!("Зеркало {owner}/{repo} синхронизировано")),
            None,
        ),
        Err(e) => admin_redirect(None, Some(&format!("{e:#}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_untrusted_signature_badge() {
        let view = commit_signature_view(SignatureStatus::KnownUntrusted {
            fingerprint: "B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF".to_string(),
            uid: Some("Test User <test@example.com>".to_string()),
            source: "https://keys.example.test".to_string(),
        });
        assert!(view.is_known_untrusted);
        assert!(!view.is_valid);
        assert!(!view.is_unknown);
        assert_eq!(view.label, "ключ известен, но не доверен платформе");
        assert!(view.detail.contains("Test User <test@example.com>"));
        assert!(view.detail.contains("https://keys.example.test"));
        assert!(
            view.detail
                .contains("B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF")
        );

        let ssh = commit_signature_view(SignatureStatus::KnownUntrusted {
            fingerprint: "SHA256:EYcjltcfKB3+pxRX5ZAOEI6gtJkJOX0l+qT6v22B9+I".to_string(),
            uid: None,
            source: "SSH-подпись".to_string(),
        });
        assert!(ssh.is_known_untrusted);
        assert!(ssh.detail.contains("ключ из SSH-подписи"));
        assert!(
            ssh.detail
                .contains("SHA256:EYcjltcfKB3+pxRX5ZAOEI6gtJkJOX0l+qT6v22B9+I")
        );
    }

    #[test]
    fn formats_pending_signature_badge() {
        let view = commit_signature_view(SignatureStatus::Pending {
            signer: Some("B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF".to_string()),
        });
        assert!(view.is_pending);
        assert!(!view.is_valid);
        assert!(!view.is_unknown);
        assert!(!view.is_known_untrusted);
        assert_eq!(view.label, "ключ на очереди загрузки");
        assert!(
            view.detail
                .contains("B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF")
        );
    }

    #[test]
    fn validates_mirror_url_and_interval_for_new_mirror() {
        let form = CreateMirrorRepoForm {
            owner: "alice".to_string(),
            repo: "mirror".to_string(),
            url: " https://example.com/owner/repo.git ".to_string(),
            username: " user ".to_string(),
            password: "secret".to_string(),
            interval_minutes: Some("15".to_string()),
            enabled: Some("on".to_string()),
            sync_all_branches: Some("on".to_string()),
        };
        let mirror = build_mirror_config_from_form(&form).unwrap();
        assert_eq!(mirror.url, "https://example.com/owner/repo.git");
        assert_eq!(mirror.username, "user");
        assert_eq!(mirror.password, "secret");
        assert_eq!(mirror.interval_minutes, Some(15));
        assert!(mirror.enabled);
        assert!(mirror.sync_all_branches);

        let mut bad_url = form;
        bad_url.url = "https://example.com/bad url".to_string();
        assert!(build_mirror_config_from_form(&bad_url).is_err());
        bad_url.url = String::new();
        assert!(build_mirror_config_from_form(&bad_url).is_err());
        bad_url.url = "https://example.com/repo.git".to_string();
        bad_url.interval_minutes = Some("0".to_string());
        assert!(build_mirror_config_from_form(&bad_url).is_err());
    }

    #[test]
    fn parses_auto_mirror_owner_and_repo_from_http_url() {
        assert_eq!(
            parse_auto_mirror_target("https://example.com/alice/project").unwrap(),
            ("alice".to_string(), "project".to_string())
        );
        assert_eq!(
            parse_auto_mirror_target(" https://example.com/alice/project.git ").unwrap(),
            ("alice".to_string(), "project".to_string())
        );
        assert_eq!(
            parse_auto_mirror_target("http://example.com/alice/project/?x=1#frag").unwrap(),
            ("alice".to_string(), "project".to_string())
        );
        assert_eq!(
            parse_auto_mirror_target("https://example.com/alice/project/").unwrap(),
            ("alice".to_string(), "project".to_string())
        );

        for bad in [
            "https://example.com/alice",
            "https://example.com/alice/repo/extra",
            "https://example.com/",
            "https://example.com/public/repo",
            "https://example.com/../repo",
            "https://example.com/alice/repo name",
            "ssh://example.com/alice/repo",
            "/local/alice/repo",
            "",
        ] {
            assert!(
                parse_auto_mirror_target(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn generates_strong_random_auto_user_password() {
        let first = generate_auto_user_password().unwrap();
        let second = generate_auto_user_password().unwrap();
        assert!(first.len() > 12);
        assert!(second.len() > 12);
        assert_ne!(first, second);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
    }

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
        assert_eq!(
            tree_url_at("alice", "repo", None, None, &[]),
            "/repo/alice/repo"
        );
        assert_eq!(
            tree_url_at("alice", "repo", None, Some("feature/x"), &[]),
            "/repo/alice/repo?branch=feature%2Fx"
        );
        assert_eq!(
            tree_url_at("alice", "repo", None, None, &components),
            "/repo/alice/repo/tree/src/a%20b%23c%3F.rs"
        );
        assert_eq!(
            blob_url_at("alice", "repo", None, None, &components),
            "/repo/alice/repo/blob/src/a%20b%23c%3F.rs"
        );
        assert_eq!(
            tree_url_at("alice", "repo", Some("abcdef1"), None, &[]),
            "/repo/alice/repo/commit/abcdef1"
        );
        assert_eq!(
            blob_url_at("alice", "repo", Some("abcdef1"), None, &components),
            "/repo/alice/repo/commit/abcdef1/blob/src/a%20b%23c%3F.rs"
        );
        assert_eq!(
            branch_url("/repo/alice/repo/commits?page=2".to_string(), Some("main")),
            "/repo/alice/repo/commits?page=2&branch=main"
        );
    }

    #[test]
    fn builds_clone_urls_from_request_host() {
        let mut config = Config::default();
        config.http.host = "::".to_string();
        config.http.port = 10004;
        config.ssh.port = 10005;

        let mut headers = HeaderMap::new();
        headers.insert(HOST, "127.0.0.1:10004".parse().unwrap());
        let authority = request_authority(&headers, &config);
        assert_eq!(
            clone_urls(&config, &authority, "alice", "repo", "public"),
            (
                "http://127.0.0.1:10004/alice/repo".to_string(),
                "ssh://public@127.0.0.1:10005/alice/repo".to_string(),
            )
        );
        assert_eq!(
            clone_urls(&config, &authority, "alice", "repo", "alice").1,
            "ssh://alice@127.0.0.1:10005/alice/repo"
        );
        assert_eq!(
            public_clone_urls(&config, &authority, "alice", "repo"),
            (
                "http://127.0.0.1:10004/alice/repo".to_string(),
                "ssh://public@127.0.0.1:10005/alice/repo".to_string(),
            )
        );

        let mut headers = HeaderMap::new();
        headers.insert(HOST, "[2001:db8::1]:10004".parse().unwrap());
        assert_eq!(
            clone_urls(
                &config,
                &request_authority(&headers, &config),
                "alice",
                "repo",
                "public",
            ),
            (
                "http://[2001:db8::1]:10004/alice/repo".to_string(),
                "ssh://public@[2001:db8::1]:10005/alice/repo".to_string(),
            )
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-host",
            "git.example.com, proxy.internal".parse().unwrap(),
        );
        assert_eq!(request_authority(&headers, &config), "git.example.com");

        let headers = HeaderMap::new();
        assert_eq!(request_authority(&headers, &config), "localhost:10004");

        assert_eq!(host_without_port("git.example.com"), "git.example.com");
        assert_eq!(host_without_port("example.com:8080"), "example.com");
        assert_eq!(host_without_port("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(host_without_port("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(host_without_port("[2001:db8::1]:8080"), "[2001:db8::1]");
    }

    #[test]
    fn parses_compare_selection_from_query() {
        let selection = parse_compare_selection(Some("commit=abc1234&commit=def5678"));
        assert_eq!(selection.commits, vec!["abc1234", "def5678"]);
        assert!(selection.from.is_none());
        assert!(selection.to.is_none());

        let selection = parse_compare_selection(Some("from=abc1234&to=def5678&x=1"));
        assert_eq!(selection.from.as_deref(), Some("abc1234"));
        assert_eq!(selection.to.as_deref(), Some("def5678"));
        assert_eq!(selection.commits.len(), 0);

        let selection = parse_compare_selection(Some("from=abc%31&commit=a+b"));
        assert_eq!(selection.from.as_deref(), Some("abc1"));
        assert_eq!(selection.commits, vec!["a b"]);

        let selection = parse_compare_selection(None);
        assert!(selection.from.is_none());
        assert!(selection.to.is_none());
        assert_eq!(selection.commits.len(), 0);
    }

    #[test]
    fn validates_commit_revs() {
        assert_eq!(parse_commit_rev("abcdef1"), Some("abcdef1"));
        assert_eq!(
            parse_commit_rev(&"a".repeat(40)),
            Some("a".repeat(40).as_str())
        );
        assert_eq!(parse_commit_rev("abcdef"), None);
        assert_eq!(parse_commit_rev("abcdefg"), None);
        assert_eq!(parse_commit_rev("../HEAD"), None);
        assert_eq!(parse_commit_rev("HEAD"), None);
    }

    #[test]
    fn parses_issue_numbers_and_pages() {
        assert_eq!(parse_issue_number("1"), Some(1));
        assert_eq!(parse_issue_number("42"), Some(42));
        assert_eq!(parse_issue_number("0"), None);
        assert_eq!(parse_issue_number("-1"), None);
        assert_eq!(parse_issue_number("+1"), None);
        assert_eq!(parse_issue_number("1a"), None);
        assert_eq!(parse_issue_number(""), None);

        assert_eq!(parse_page(None), 1);
        assert_eq!(parse_page(Some("3")), 3);
        assert_eq!(parse_page(Some("0")), 1);
        assert_eq!(parse_page(Some("bad")), 1);
        assert_eq!(parse_page(Some("999999")), MAX_ISSUES_PAGE);
    }

    #[test]
    fn formats_comment_counts_and_issue_messages() {
        assert_eq!(format_comment_count(0), "0 комментариев");
        assert_eq!(format_comment_count(1), "1 комментарий");
        assert_eq!(format_comment_count(2), "2 комментария");
        assert_eq!(format_comment_count(4), "4 комментария");
        assert_eq!(format_comment_count(5), "5 комментариев");
        assert_eq!(format_comment_count(11), "11 комментариев");
        assert_eq!(format_comment_count(21), "21 комментарий");
        assert_eq!(format_comment_count(-3), "0 комментариев");

        assert_eq!(
            issue_message(Some("created")).as_deref(),
            Some("Issue создан")
        );
        assert_eq!(
            issue_message(Some("comment")).as_deref(),
            Some("Комментарий добавлен")
        );
        assert_eq!(
            issue_message(Some("state")).as_deref(),
            Some("Статус issue обновлён")
        );
        assert_eq!(
            issue_message(Some("edited")).as_deref(),
            Some("Issue обновлён")
        );
        assert_eq!(
            issue_message(Some("comment_edited")).as_deref(),
            Some("Комментарий изменён")
        );
        assert_eq!(
            issue_message(Some("comment_unchanged")).as_deref(),
            Some("Комментарий не изменён")
        );
        assert_eq!(
            issue_message(Some("comment_deleted")).as_deref(),
            Some("Комментарий удалён")
        );
        assert_eq!(issue_message(None), None);
    }

    #[test]
    fn builds_comment_diff_revisions() {
        use crate::issues::{IssueComment, IssueCommentRevision};
        let comment = IssueComment {
            id: "0123456789abcdef01234567".to_string(),
            author: "alice".to_string(),
            body: "line1\nline2 changed\nline3".to_string(),
            created_at: 100,
            edited_at: Some(300),
            edited_by: Some("bob".to_string()),
            revisions: vec![
                IssueCommentRevision {
                    body: "line1\nline2\nline3".to_string(),
                    edited_at: 200,
                    edited_by: "alice".to_string(),
                },
                IssueCommentRevision {
                    body: "line1\nline2 changed".to_string(),
                    edited_at: 300,
                    edited_by: "bob".to_string(),
                },
            ],
        };
        let label = comment_edited_label(&comment, 380).unwrap();
        assert_eq!(label, "изменён bob · 1 мин назад");
        let revisions = comment_revision_views(&comment, 380);
        assert_eq!(revisions.len(), 2);
        assert_eq!(revisions[0].number, 1);
        assert_eq!(revisions[0].edited_by, "alice");
        assert_eq!(revisions[0].additions, 1);
        assert_eq!(revisions[0].deletions, 2);
        assert!(
            revisions[0]
                .hunks
                .iter()
                .flat_map(|hunk| &hunk.lines)
                .any(|line| line.sign == "+" && line.text == "line2 changed")
        );
        assert_eq!(revisions[1].number, 2);
        assert_eq!(revisions[1].edited_by, "bob");
        assert_eq!(revisions[1].additions, 1);
        assert_eq!(revisions[1].deletions, 0);

        let issue = Issue {
            number: 1,
            title: "t".to_string(),
            body: String::new(),
            author: "alice".to_string(),
            state: IssueState::Open,
            created_at: 100,
            updated_at: 300,
            closed_at: None,
            closed_by: None,
            comments: vec![comment],
        };
        let id = issue.comments[0].id.clone();
        let (parsed, found) = find_issue_comment(&issue, &id).unwrap();
        assert_eq!(parsed.to_hex(), id);
        assert_eq!(found.author, "alice");
        assert!(find_issue_comment(&issue, "bad").is_none());
        assert!(find_issue_comment(&issue, "000000000000000000000000").is_none());
    }

    #[test]
    fn builds_issue_list_urls_and_tabs() {
        assert_eq!(
            issue_list_url("alice", "repo", IssueFilter::Open, 1),
            "/repo/alice/repo/issues?state=open"
        );
        assert_eq!(
            issue_list_url("alice", "repo", IssueFilter::All, 2),
            "/repo/alice/repo/issues?state=all&page=2"
        );
        let tabs = build_issue_tabs(
            "alice",
            "repo",
            IssueFilter::Closed,
            crate::issues::IssueCounts { open: 2, closed: 3 },
        );
        assert_eq!(tabs.len(), 3);
        assert!(tabs[1].active);
        assert_eq!(tabs[0].count, 2);
        assert_eq!(tabs[1].count, 3);
        assert_eq!(tabs[2].count, 5);
        assert_eq!(
            IssueFilter::parse(Some("closed")).state(),
            Some(IssueState::Closed)
        );
        assert_eq!(IssueFilter::parse(Some("all")).state(), None);
        assert_eq!(IssueFilter::parse(None), IssueFilter::Open);
    }

    #[test]
    fn parses_pull_form_source_repository() {
        let mut form = PullForm {
            title: String::new(),
            body: String::new(),
            source_branch: String::new(),
            target_branch: String::new(),
            source_owner: String::new(),
            source_repo: String::new(),
        };
        assert_eq!(
            parse_pull_form_source("alice", "repo", &form).unwrap(),
            ("alice".to_string(), "repo".to_string())
        );

        form.source_owner = " bob ".to_string();
        form.source_repo = " fork ".to_string();
        assert_eq!(
            parse_pull_form_source("alice", "repo", &form).unwrap(),
            ("bob".to_string(), "fork".to_string())
        );

        form.source_owner = "bob".to_string();
        form.source_repo = String::new();
        assert_eq!(
            parse_pull_form_source("alice", "repo", &form)
                .unwrap_err()
                .status(),
            StatusCode::BAD_REQUEST
        );

        form.source_owner = "public".to_string();
        form.source_repo = "fork".to_string();
        assert_eq!(
            parse_pull_form_source("alice", "repo", &form)
                .unwrap_err()
                .status(),
            StatusCode::BAD_REQUEST
        );

        form.source_owner = "bob/repo".to_string();
        form.source_repo = "fork".to_string();
        assert_eq!(
            parse_pull_form_source("alice", "repo", &form)
                .unwrap_err()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn parses_source_repository_reference() {
        assert_eq!(
            parse_repo_reference(" alice/repo "),
            Some(("alice".to_string(), "repo".to_string()))
        );
        assert_eq!(parse_repo_reference("alice"), None);
        assert_eq!(parse_repo_reference("alice/repo/extra"), None);
        assert_eq!(parse_repo_reference("public/repo"), None);
        assert_eq!(parse_repo_reference("../repo"), None);
        assert_eq!(parse_repo_reference("alice/.."), None);
        assert_eq!(parse_repo_reference("/repo"), None);
    }

    #[test]
    fn builds_cumulative_breadcrumbs() {
        let components = vec!["src".to_string(), "web".to_string()];
        let crumbs = build_breadcrumbs("alice", "repo", None, None, &components);
        assert_eq!(crumbs.len(), 2);
        assert_eq!(crumbs[0].name, "src");
        assert_eq!(crumbs[0].url, "/repo/alice/repo/tree/src");
        assert_eq!(crumbs[1].name, "web");
        assert_eq!(crumbs[1].url, "/repo/alice/repo/tree/src/web");

        let crumbs = build_breadcrumbs("alice", "repo", None, Some("dev"), &components);
        assert_eq!(crumbs[0].url, "/repo/alice/repo/tree/src?branch=dev");

        let crumbs = build_breadcrumbs("alice", "repo", Some("abcdef1"), None, &components);
        assert_eq!(crumbs[0].url, "/repo/alice/repo/commit/abcdef1/tree/src");
        assert_eq!(
            crumbs[1].url,
            "/repo/alice/repo/commit/abcdef1/tree/src/web"
        );
    }
}
