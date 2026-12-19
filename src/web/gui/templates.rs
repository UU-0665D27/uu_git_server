use crate::gpg::GpgKeyInfo;
use askama::Template;

#[derive(Template)]
#[template(path = "gui/login.html")]
pub struct LoginTemplate {
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "gui/register.html")]
pub struct RegisterTemplate {
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "gui/error.html")]
pub struct ErrorTemplate {
    pub title: String,
    pub message: String,
}

/// Язык в карточке репозитория: название и доля в процентах.
#[derive(Clone)]
pub struct LanguageView {
    pub name: String,
    pub percent: u8,
}

#[derive(Clone)]
pub struct RepoEntry {
    pub path: String,
    pub http_url: String,
    pub ssh_url: String,
    /// Адреса для анонимного (публичного) клонирования через HTTP.
    pub public_http_url: String,
    /// Адрес с SSH-пользователем `public` для чтения публичного репозитория.
    pub public_ssh_url: String,
    pub is_private: bool,
    /// Роль/уровень доступа текущего пользователя в карточке репозитория.
    pub access_label: String,
    pub languages: Vec<LanguageView>,
    pub languages_csv: String,
    pub updated_label: String,
    pub updated_ts: i64,
}

/// Карточка/ссылка организации в списках и сайдбаре.
#[derive(Clone)]
pub struct OrganizationCardView {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub avatar_url: Option<String>,
    pub avatar_initial: String,
    pub member_count: usize,
    pub repo_count: usize,
    /// Роль текущего пользователя (если он участник).
    pub role_label: Option<String>,
}

/// Участник организации на странице организации.
#[derive(Clone)]
pub struct OrganizationMemberView {
    pub username: String,
    pub role: String,
    pub role_label: String,
}

/// Участник организации на странице настроек.
#[derive(Clone)]
pub struct OrganizationSettingsMemberView {
    pub username: String,
    pub role: String,
    pub role_label: String,
    pub is_self: bool,
}

#[derive(Template)]
#[template(path = "gui/dashboard.html")]
pub struct DashboardTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub repos: Vec<RepoEntry>,
    pub languages: Vec<String>,
    pub organizations: Vec<OrganizationCardView>,
    /// Куда можно создать репозиторий: сам пользователь и его организации.
    pub repo_owners: Vec<String>,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "gui/organizations.html")]
pub struct OrganizationsTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub organizations: Vec<OrganizationCardView>,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "gui/org.html")]
pub struct OrganizationTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub avatar_url: Option<String>,
    pub org_initial: String,
    pub role_label: Option<String>,
    pub can_manage: bool,
    pub can_create_repo: bool,
    pub repos: Vec<RepoEntry>,
    pub members: Vec<OrganizationMemberView>,
    pub settings_url: String,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "gui/org_settings.html")]
pub struct OrganizationSettingsTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub avatar_url: Option<String>,
    pub org_initial: String,
    pub members: Vec<OrganizationSettingsMemberView>,
    pub available_users: Vec<String>,
    pub transfer_users: Vec<String>,
    pub can_delete: bool,
    pub can_transfer: bool,
    pub repo_count: usize,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct Breadcrumb {
    pub name: String,
    pub url: String,
}

#[derive(Clone)]
pub struct FileEntryView {
    pub name: String,
    /// Пустая строка означает, что строку нельзя открыть (например, submodule).
    pub url: String,
    pub is_dir: bool,
    pub is_submodule: bool,
    pub size_label: String,
}

/// Вариант в выпадающем списке веток.
#[derive(Clone)]
pub struct BranchOptionView {
    pub name: String,
    pub url: String,
    pub is_current: bool,
}

/// Ссылка на репозиторий в списке форков или в строке «Forked from».
#[derive(Clone)]
pub struct ForkLinkView {
    pub path: String,
    pub url: String,
}

// Флаги отображения намеренно плоские: это модель представления, а не домен.
#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/repo.html")]
pub struct RepoViewTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub branch: Option<String>,
    pub branches: Vec<BranchOptionView>,
    pub head_short_id: Option<String>,
    pub head_summary: Option<String>,
    pub head_commit_url: String,
    pub history_url: String,
    /// Ссылка на diff текущего коммита, когда открыт просмотр коммита.
    pub commit_diff_url: Option<String>,
    pub at_commit: bool,
    pub breadcrumbs: Vec<Breadcrumb>,
    pub parent_url: Option<String>,
    pub entries: Vec<FileEntryView>,
    /// В репозитории ещё нет ни одного коммита.
    pub empty: bool,
    pub http_url: String,
    pub ssh_url: String,
    pub public_http_url: String,
    pub public_ssh_url: String,
    /// Ссылка на форму создания форка этого репозитория.
    pub fork_url: String,
    /// Форма PR в upstream-репозиторий (для форка, если пользователь вошёл).
    pub upstream_pull_url: Option<String>,
    /// Upstream, от которого создан этот форк (если это форк).
    pub forked_from: Option<ForkLinkView>,
    /// Доступные зрителю форки этого репозитория.
    pub forks: Vec<ForkLinkView>,
}

/// Форма создания форка репозитория.
#[derive(Template)]
#[template(path = "gui/fork_form.html")]
pub struct ForkFormTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub owners: Vec<String>,
    pub name_value: String,
    pub action_url: String,
    pub cancel_url: String,
    pub error: Option<String>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/blob.html")]
pub struct BlobTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub branch: Option<String>,
    pub branches: Vec<BranchOptionView>,
    pub head_short_id: Option<String>,
    pub head_summary: Option<String>,
    pub head_commit_url: String,
    pub history_url: String,
    /// Ссылка на diff текущего коммита, когда открыт просмотр коммита.
    pub commit_diff_url: Option<String>,
    pub at_commit: bool,
    pub breadcrumbs: Vec<Breadcrumb>,
    pub file_name: String,
    pub size_label: String,
    pub content: Option<String>,
    pub notice: String,
    pub is_symlink: bool,
    pub http_url: String,
    pub ssh_url: String,
}

/// Статус GPG/SSH-подписи коммита для списка истории.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct CommitSignatureView {
    pub is_valid: bool,
    pub is_unknown: bool,
    /// Ключ найден (на keyserver или внутри SSH-подписи), но не доверен платформе.
    pub is_known_untrusted: bool,
    /// Ключ поставлен в очередь фоновой загрузки с keyserver'а.
    pub is_pending: bool,
    pub label: String,
    pub detail: String,
}

/// Коммит в списке истории.
#[derive(Clone)]
pub struct CommitEntryView {
    /// Полный SHA коммита для чекбокса сравнения.
    pub id: String,
    pub short_id: String,
    pub summary: String,
    /// Дополнительный текст сообщения, который не помещается в строку-заголовок.
    pub full_message: Option<String>,
    pub author: String,
    pub date_label: String,
    pub is_merge: bool,
    pub url: String,
    pub diff_url: String,
    pub signature: Option<CommitSignatureView>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/commits.html")]
pub struct CommitsTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub branch: Option<String>,
    pub branches: Vec<BranchOptionView>,
    pub files_url: String,
    pub commits: Vec<CommitEntryView>,
    pub empty: bool,
    pub prev_url: Option<String>,
    pub next_url: Option<String>,
    pub http_url: String,
    pub ssh_url: String,
}

/// Строка unified diff в представлении файла.
#[derive(Clone)]
pub struct DiffLineView {
    pub kind_class: String,
    pub sign: String,
    pub old_line: String,
    pub new_line: String,
    pub text: String,
}

/// Хунк unified diff.
#[derive(Clone)]
pub struct DiffHunkView {
    pub header: String,
    pub lines: Vec<DiffLineView>,
}

/// Изменённый файл в diff-представлении.
#[derive(Clone)]
pub struct FileDiffView {
    pub anchor: String,
    pub path: String,
    pub old_path: Option<String>,
    pub kind_class: String,
    pub kind_label: String,
    pub additions: u32,
    pub deletions: u32,
    pub has_stats: bool,
    pub hunks: Vec<DiffHunkView>,
    pub notice: Option<String>,
}

/// Сводка изменений для страниц diff и сравнения коммитов.
#[derive(Clone)]
pub struct DiffSummaryView {
    pub files: Vec<FileDiffView>,
    pub total_files: usize,
    pub additions: u32,
    pub deletions: u32,
    pub truncated: bool,
}

/// Краткая ссылка на коммит на странице сравнения.
#[derive(Clone)]
pub struct CommitRefView {
    pub id: String,
    pub short_id: String,
    pub summary: String,
    pub author: String,
    pub date_label: String,
    pub url: String,
    pub diff_url: String,
}

/// Страница diff одного коммита.
#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/commit_diff.html")]
pub struct CommitDiffTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub commit_id: String,
    pub commit_short_id: String,
    pub summary: String,
    pub message: String,
    pub author: String,
    pub date_label: String,
    pub is_merge: bool,
    pub signature: Option<CommitSignatureView>,
    pub commit_url: String,
    pub history_url: String,
    pub note: Option<String>,
    pub changes: DiffSummaryView,
}

/// Страница сравнения двух выбранных коммитов.
#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/compare.html")]
pub struct CompareTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub base: CommitRefView,
    pub head: CommitRefView,
    pub history_url: String,
    pub files_url: String,
    pub changes: DiffSummaryView,
}

/// Вкладка фильтра списка issue.
#[derive(Clone)]
pub struct IssueTabView {
    pub label: String,
    pub url: String,
    pub count: u64,
    pub active: bool,
}

/// Issue в списке репозитория.
#[derive(Clone)]
pub struct IssueEntryView {
    pub number: i64,
    pub title: String,
    pub author: String,
    pub state_class: String,
    pub state_label: String,
    pub comments_label: String,
    pub created_label: String,
    pub updated_label: String,
    pub url: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/issues.html")]
pub struct IssuesTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub tabs: Vec<IssueTabView>,
    pub issues: Vec<IssueEntryView>,
    pub can_create: bool,
    pub new_issue_url: String,
    pub issues_url: String,
    pub files_url: String,
    pub history_url: String,
    pub prev_url: Option<String>,
    pub next_url: Option<String>,
    pub message: Option<String>,
    pub error: Option<String>,
}

/// Одно изменение комментария: diff от предыдущего текста к следующему.
#[derive(Clone)]
pub struct IssueCommentRevisionView {
    pub number: usize,
    pub edited_by: String,
    pub edited_label: String,
    pub additions: u32,
    pub deletions: u32,
    pub truncated: bool,
    pub hunks: Vec<DiffHunkView>,
}

/// Комментарий к issue на странице просмотра.
#[derive(Clone)]
pub struct IssueCommentView {
    pub id: String,
    pub author: String,
    pub author_initial: String,
    pub body: String,
    pub created_label: String,
    /// Заполнено, если комментарий редактировали.
    pub edited_label: Option<String>,
    pub can_edit: bool,
    pub edit_url: String,
    pub delete_url: String,
    pub revisions: Vec<IssueCommentRevisionView>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/issue.html")]
pub struct IssueTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub number: i64,
    pub title: String,
    pub body: String,
    pub author: String,
    pub author_initial: String,
    pub state_class: String,
    pub state_label: String,
    pub is_closed: bool,
    pub created_label: String,
    pub updated_label: String,
    pub closed_note: Option<String>,
    pub comments: Vec<IssueCommentView>,
    pub can_modify: bool,
    pub can_edit: bool,
    pub edit_url: String,
    pub state_action: String,
    pub comment_action: String,
    pub issues_url: String,
    pub files_url: String,
    pub history_url: String,
    pub message: Option<String>,
    pub error: Option<String>,
}

/// Форма создания или редактирования issue.
#[derive(Template)]
#[template(path = "gui/issue_form.html")]
pub struct IssueFormTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub heading: String,
    pub action_url: String,
    pub cancel_url: String,
    pub submit_label: String,
    pub title_value: String,
    pub body_value: String,
    pub error: Option<String>,
    pub issues_url: String,
    pub files_url: String,
    pub history_url: String,
}

/// Форма редактирования комментария к issue.
#[derive(Template)]
#[template(path = "gui/issue_comment_form.html")]
pub struct IssueCommentFormTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub number: i64,
    pub comment_author: String,
    pub heading: String,
    pub action_url: String,
    pub cancel_url: String,
    pub body_value: String,
    pub error: Option<String>,
    pub issues_url: String,
    pub issue_url: String,
    pub files_url: String,
    pub history_url: String,
}

/// Вкладка фильтра списка pull request.
#[derive(Clone)]
pub struct PullTabView {
    pub label: String,
    pub url: String,
    pub count: u64,
    pub active: bool,
}

/// Pull request в списке репозитория.
#[derive(Clone)]
pub struct PullEntryView {
    pub number: i64,
    pub title: String,
    pub author: String,
    pub state_class: String,
    pub state_label: String,
    pub branches_label: String,
    pub comments_label: String,
    pub created_label: String,
    pub updated_label: String,
    pub url: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/pulls.html")]
pub struct PullsTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub tabs: Vec<PullTabView>,
    pub pulls: Vec<PullEntryView>,
    pub can_create: bool,
    pub new_pull_url: String,
    pub pulls_url: String,
    pub issues_url: String,
    pub files_url: String,
    pub history_url: String,
    pub prev_url: Option<String>,
    pub next_url: Option<String>,
    pub message: Option<String>,
    pub error: Option<String>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/pull.html")]
pub struct PullTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub issues_enabled: bool,
    pub number: i64,
    pub title: String,
    pub body: String,
    pub author: String,
    pub author_initial: String,
    pub state_class: String,
    pub state_label: String,
    pub is_open: bool,
    pub is_closed: bool,
    pub is_merged: bool,
    pub source_branch: String,
    pub target_branch: String,
    /// Репозиторий-источник, если PR открыт из форка/другого репозитория.
    pub source_repo_label: Option<String>,
    pub source_repo_url: Option<String>,
    pub created_label: String,
    pub updated_label: String,
    pub closed_note: Option<String>,
    pub merged_note: Option<String>,
    pub merged_commit_short: Option<String>,
    pub merged_commit_url: Option<String>,
    pub comments: Vec<IssueCommentView>,
    pub can_modify: bool,
    pub can_merge: bool,
    pub can_edit: bool,
    pub edit_url: String,
    pub state_action: String,
    pub merge_action: String,
    pub comment_action: String,
    pub pulls_url: String,
    pub issues_url: String,
    pub files_url: String,
    pub history_url: String,
    pub changes: DiffSummaryView,
    pub message: Option<String>,
    pub error: Option<String>,
}

/// Вариант ветки в форме создания pull request.
#[derive(Clone)]
pub struct PullBranchOptionView {
    pub name: String,
    pub selected: bool,
}

/// Форма создания или редактирования pull request.
#[allow(clippy::struct_excessive_bools)]
#[derive(Template)]
#[template(path = "gui/pull_form.html")]
pub struct PullFormTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub heading: String,
    pub action_url: String,
    pub cancel_url: String,
    pub submit_label: String,
    pub is_edit: bool,
    pub title_value: String,
    pub body_value: String,
    pub source_value: String,
    pub target_value: String,
    pub source_owner_value: String,
    pub source_repo_value: String,
    pub source_repo_label: Option<String>,
    pub source_branches: Vec<PullBranchOptionView>,
    pub target_branches: Vec<PullBranchOptionView>,
    pub error: Option<String>,
    pub pulls_url: String,
    pub files_url: String,
    pub history_url: String,
}

/// Форма редактирования комментария к pull request.
#[derive(Template)]
#[template(path = "gui/pull_comment_form.html")]
pub struct PullCommentFormTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub is_owner: bool,
    pub number: i64,
    pub comment_author: String,
    pub heading: String,
    pub action_url: String,
    pub cancel_url: String,
    pub body_value: String,
    pub error: Option<String>,
    pub pulls_url: String,
    pub pull_url: String,
    pub files_url: String,
    pub history_url: String,
}

/// Ветка, увиденная на upstream-сервере.
#[derive(Clone)]
pub struct UpstreamBranchView {
    pub name: String,
    pub is_selected: bool,
}

/// Текущие настройки зеркала для страницы настроек.
#[derive(Clone)]
pub struct MirrorView {
    pub url: String,
    pub username: String,
    pub enabled: bool,
    pub sync_all_branches: bool,
    pub branches: Vec<String>,
    pub interval_minutes: Option<u64>,
    pub last_sync_label: Option<String>,
    pub last_result: Option<String>,
    pub last_error: Option<String>,
}

/// Переключаемая возможность репозитория в списке действий настроек.
#[derive(Clone)]
pub struct RepoActionView {
    pub id: String,
    pub title: String,
    pub description: String,
    pub enabled: bool,
    pub action_url: String,
}

#[derive(Template)]
#[template(path = "gui/settings.html")]
pub struct SettingsTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub owner: String,
    pub repo: String,
    pub is_private: bool,
    pub default_branch: Option<String>,
    pub branches: Vec<String>,
    pub collaborators: Vec<String>,
    /// Пользователи, которым можно перенести репозиторий (кроме текущего владельца).
    pub transfer_users: Vec<String>,
    pub http_url: String,
    pub ssh_url: String,
    pub public_http_url: String,
    pub public_ssh_url: String,
    pub message: Option<String>,
    pub error: Option<String>,
    pub mirror: Option<MirrorView>,
    pub upstream_branches: Vec<UpstreamBranchView>,
    pub branches_loaded: bool,
    pub branches_error: Option<String>,
    pub global_mirror_interval: u64,
    pub actions: Vec<RepoActionView>,
}

/// Пользователь в админ-панели.
#[derive(Clone)]
pub struct AdminUserView {
    pub username: String,
    pub is_admin: bool,
    pub public_keys: Vec<String>,
    pub gpg_keys: Vec<GpgKeyInfo>,
    pub is_self: bool,
}

/// Репозиторий в админ-панели.
#[derive(Clone)]
pub struct AdminRepoView {
    pub owner: String,
    pub repo: String,
    pub path: String,
    pub is_private: bool,
    pub has_mirror: bool,
    pub mirror_enabled: bool,
    pub mirror_url: Option<String>,
    pub mirror_interval: Option<u64>,
    pub mirror_last_sync: Option<String>,
    pub mirror_result: Option<String>,
    pub mirror_error: Option<String>,
}

/// Организация в админ-панели.
#[derive(Clone)]
pub struct AdminOrgView {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub member_count: usize,
    pub repo_count: usize,
}

#[derive(Template)]
#[template(path = "gui/admin.html")]
pub struct AdminTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub users: Vec<AdminUserView>,
    pub repos: Vec<AdminRepoView>,
    pub organizations: Vec<AdminOrgView>,
    /// Все существующие владельцы (пользователи и организации) для форм зеркал.
    pub owners: Vec<String>,
    pub mirror_interval: u64,
    pub message: Option<String>,
    pub error: Option<String>,
}

/// Личная панель настроек пользователя.
#[derive(Template)]
#[template(path = "gui/user_settings.html")]
pub struct UserSettingsTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub public_keys: Vec<String>,
    pub gpg_keys: Vec<GpgKeyInfo>,
    pub message: Option<String>,
    pub error: Option<String>,
}

/// Человекочитаемая подпись «обновлён ...» для списка репозиториев.
#[must_use]
pub fn format_updated_label(updated_ts: i64, now_ts: i64) -> String {
    let diff = now_ts.saturating_sub(updated_ts).max(0);
    if diff < 60 {
        "обновлён только что".to_string()
    } else if diff < 3_600 {
        format!("обновлён {} мин назад", diff / 60)
    } else if diff < 86_400 {
        format!("обновлён {} ч назад", diff / 3_600)
    } else if diff < 172_800 {
        "обновлён вчера".to_string()
    } else if diff < 2_592_000 {
        format!("обновлён {} дн. назад", diff / 86_400)
    } else if diff < 31_536_000 {
        format!("обновлён {} мес. назад", diff / 2_592_000)
    } else {
        format!("обновлён {} г. назад", diff / 31_536_000)
    }
}

/// Человекочитаемая относительная метка времени для issue и комментариев.
#[must_use]
pub fn format_time_label(ts: i64, now_ts: i64) -> String {
    let diff = now_ts.saturating_sub(ts).max(0);
    if diff < 60 {
        "только что".to_string()
    } else if diff < 3_600 {
        format!("{} мин назад", diff / 60)
    } else if diff < 86_400 {
        format!("{} ч назад", diff / 3_600)
    } else if diff < 172_800 {
        "вчера".to_string()
    } else if diff < 2_592_000 {
        format!("{} дн. назад", diff / 86_400)
    } else if diff < 31_536_000 {
        format!("{} мес. назад", diff / 2_592_000)
    } else {
        format!("{} г. назад", diff / 31_536_000)
    }
}

/// Небольшой хелпер, чтобы не тащить `askama::Error`  в хендлеры axum
pub trait RenderOr500: Template {
    fn render_or_500(&self) -> String {
        self.render()
            .unwrap_or_else(|e| format!("template error: {e}"))
    }
}
impl<T: Template> RenderOr500 for T {}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str) -> RepoEntry {
        RepoEntry {
            path: path.to_string(),
            http_url: path.to_string(),
            ssh_url: path.to_string(),
            public_http_url: path.to_string(),
            public_ssh_url: path.to_string(),
            is_private: false,
            access_label: path.to_string(),
            languages: vec![LanguageView {
                name: path.to_string(),
                percent: 100,
            }],
            languages_csv: path.to_string(),
            updated_label: path.to_string(),
            updated_ts: 0,
        }
    }

    #[test]
    fn formats_updated_label() {
        let now = 1_800_000_000;
        assert_eq!(format_updated_label(now, now), "обновлён только что");
        assert_eq!(format_updated_label(now - 120, now), "обновлён 2 мин назад");
        assert_eq!(format_updated_label(now - 7_200, now), "обновлён 2 ч назад");
        assert_eq!(format_updated_label(now - 90_000, now), "обновлён вчера");
        assert_eq!(
            format_updated_label(now - 259_200, now),
            "обновлён 3 дн. назад"
        );
        assert_eq!(
            format_updated_label(now - 5_184_000, now),
            "обновлён 2 мес. назад"
        );
        assert_eq!(
            format_updated_label(now - 63_072_000, now),
            "обновлён 2 г. назад"
        );
    }

    #[test]
    fn templates_escape_reflected_and_stored_values() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";

        let login = LoginTemplate {
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(login.contains(escaped));
        assert!(!login.contains(payload));

        let register = RegisterTemplate {
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(register.contains(escaped));
        assert!(!register.contains(payload));

        let error = ErrorTemplate {
            title: payload.to_string(),
            message: payload.to_string(),
        }
        .render_or_500();
        assert!(error.contains(escaped));
        assert!(!error.contains(payload));

        let dashboard = DashboardTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            repos: vec![entry(payload)],
            languages: vec![payload.to_string()],
            organizations: vec![OrganizationCardView {
                name: payload.to_string(),
                display_name: payload.to_string(),
                description: payload.to_string(),
                avatar_url: Some(payload.to_string()),
                avatar_initial: payload.to_string(),
                member_count: 1,
                repo_count: 1,
                role_label: Some(payload.to_string()),
            }],
            repo_owners: vec![payload.to_string()],
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(dashboard.contains(escaped));
        assert!(!dashboard.contains(payload));

        let settings = SettingsTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            default_branch: Some(payload.to_string()),
            branches: vec![payload.to_string()],
            collaborators: vec![payload.to_string()],
            transfer_users: vec![payload.to_string()],
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
            public_http_url: payload.to_string(),
            public_ssh_url: payload.to_string(),
            message: Some(payload.to_string()),
            error: None,
            mirror: None,
            upstream_branches: Vec::new(),
            branches_loaded: false,
            branches_error: None,
            global_mirror_interval: 60,
            actions: vec![RepoActionView {
                id: payload.to_string(),
                title: payload.to_string(),
                description: payload.to_string(),
                enabled: true,
                action_url: payload.to_string(),
            }],
        }
        .render_or_500();
        assert!(settings.contains(escaped));
        assert!(!settings.contains(payload));
    }

    #[test]
    fn templates_escape_repo_fork_values() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";

        let repo_view = RepoViewTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            is_owner: true,
            issues_enabled: true,
            branch: Some(payload.to_string()),
            branches: vec![
                BranchOptionView {
                    name: payload.to_string(),
                    url: payload.to_string(),
                    is_current: true,
                },
                BranchOptionView {
                    name: "main".to_string(),
                    url: "/repo/main".to_string(),
                    is_current: false,
                },
            ],
            head_short_id: Some(payload.to_string()),
            head_summary: Some(payload.to_string()),
            head_commit_url: payload.to_string(),
            history_url: payload.to_string(),
            commit_diff_url: Some(payload.to_string()),
            at_commit: true,
            breadcrumbs: vec![Breadcrumb {
                name: payload.to_string(),
                url: payload.to_string(),
            }],
            parent_url: Some(payload.to_string()),
            entries: vec![FileEntryView {
                name: payload.to_string(),
                url: payload.to_string(),
                is_dir: false,
                is_submodule: false,
                size_label: payload.to_string(),
            }],
            empty: false,
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
            public_http_url: payload.to_string(),
            public_ssh_url: payload.to_string(),
            fork_url: payload.to_string(),
            upstream_pull_url: Some(payload.to_string()),
            forked_from: Some(ForkLinkView {
                path: payload.to_string(),
                url: payload.to_string(),
            }),
            forks: vec![ForkLinkView {
                path: payload.to_string(),
                url: payload.to_string(),
            }],
        }
        .render_or_500();
        assert!(repo_view.contains(escaped));
        assert!(!repo_view.contains(payload));
        assert!(repo_view.contains("Публичный HTTP"));
        assert!(repo_view.contains("Публичный SSH"));
    }

    #[test]
    fn templates_escape_blob_values() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";

        let blob = BlobTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: false,
            issues_enabled: true,
            branch: Some(payload.to_string()),
            branches: vec![
                BranchOptionView {
                    name: payload.to_string(),
                    url: payload.to_string(),
                    is_current: true,
                },
                BranchOptionView {
                    name: "main".to_string(),
                    url: "/repo/main".to_string(),
                    is_current: false,
                },
            ],
            head_short_id: Some(payload.to_string()),
            head_summary: Some(payload.to_string()),
            head_commit_url: payload.to_string(),
            history_url: payload.to_string(),
            commit_diff_url: Some(payload.to_string()),
            at_commit: true,
            breadcrumbs: vec![Breadcrumb {
                name: payload.to_string(),
                url: payload.to_string(),
            }],
            file_name: payload.to_string(),
            size_label: payload.to_string(),
            content: Some(payload.to_string()),
            notice: payload.to_string(),
            is_symlink: false,
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
        }
        .render_or_500();
        assert!(blob.contains(escaped));
        assert!(!blob.contains(payload));
    }

    #[test]
    fn templates_escape_attribute_breakout_quotes() {
        let payload = r#"" autofocus onfocus="alert(1)"#;
        let escaped = "&#34; autofocus onfocus=&#34;alert(1)";
        let dashboard = DashboardTemplate {
            user: Some(payload.to_string()),
            avatar_initial: "A".to_string(),
            is_admin: false,
            repos: vec![entry(payload)],
            languages: vec![payload.to_string()],
            organizations: Vec::new(),
            repo_owners: Vec::new(),
            message: None,
            error: None,
        }
        .render_or_500();
        assert!(dashboard.contains(escaped));
        assert!(!dashboard.contains(payload));

        let settings = SettingsTemplate {
            user: "alice".to_string(),
            avatar_initial: "A".to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            default_branch: None,
            branches: Vec::new(),
            collaborators: Vec::new(),
            transfer_users: vec![payload.to_string()],
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
            public_http_url: payload.to_string(),
            public_ssh_url: payload.to_string(),
            message: None,
            error: None,
            mirror: Some(MirrorView {
                url: payload.to_string(),
                username: payload.to_string(),
                enabled: true,
                sync_all_branches: false,
                branches: vec![payload.to_string()],
                interval_minutes: Some(5),
                last_sync_label: Some(payload.to_string()),
                last_result: Some("error".to_string()),
                last_error: Some(payload.to_string()),
            }),
            upstream_branches: vec![UpstreamBranchView {
                name: payload.to_string(),
                is_selected: false,
            }],
            branches_loaded: true,
            branches_error: Some(payload.to_string()),
            global_mirror_interval: 60,
            actions: vec![RepoActionView {
                id: payload.to_string(),
                title: payload.to_string(),
                description: payload.to_string(),
                enabled: true,
                action_url: payload.to_string(),
            }],
        }
        .render_or_500();
        assert!(settings.contains(escaped));
        assert!(!settings.contains(payload));
    }

    #[test]
    fn templates_escape_repo_and_blob_attribute_breakout_quotes() {
        let payload = r#"" autofocus onfocus="alert(1)"#;
        let escaped = "&#34; autofocus onfocus=&#34;alert(1)";

        let repo_view = RepoViewTemplate {
            user: Some(payload.to_string()),
            avatar_initial: "A".to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            is_owner: true,
            issues_enabled: true,
            branch: None,
            branches: Vec::new(),
            head_short_id: None,
            head_summary: None,
            head_commit_url: String::new(),
            history_url: payload.to_string(),
            commit_diff_url: None,
            at_commit: false,
            breadcrumbs: vec![Breadcrumb {
                name: payload.to_string(),
                url: payload.to_string(),
            }],
            parent_url: Some(payload.to_string()),
            entries: vec![FileEntryView {
                name: payload.to_string(),
                url: payload.to_string(),
                is_dir: true,
                is_submodule: false,
                size_label: payload.to_string(),
            }],
            empty: false,
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
            public_http_url: payload.to_string(),
            public_ssh_url: payload.to_string(),
            fork_url: payload.to_string(),
            upstream_pull_url: Some(payload.to_string()),
            forked_from: Some(ForkLinkView {
                path: payload.to_string(),
                url: payload.to_string(),
            }),
            forks: vec![ForkLinkView {
                path: payload.to_string(),
                url: payload.to_string(),
            }],
        }
        .render_or_500();
        assert!(repo_view.contains(escaped));
        assert!(!repo_view.contains(payload));

        let blob = BlobTemplate {
            user: Some(payload.to_string()),
            avatar_initial: "A".to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            is_owner: true,
            issues_enabled: true,
            branch: None,
            branches: Vec::new(),
            head_short_id: None,
            head_summary: None,
            head_commit_url: String::new(),
            history_url: payload.to_string(),
            commit_diff_url: None,
            at_commit: false,
            breadcrumbs: vec![Breadcrumb {
                name: payload.to_string(),
                url: payload.to_string(),
            }],
            file_name: payload.to_string(),
            size_label: payload.to_string(),
            content: Some(payload.to_string()),
            notice: payload.to_string(),
            is_symlink: false,
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
        }
        .render_or_500();
        assert!(blob.contains(escaped));
        assert!(!blob.contains(payload));
    }

    #[test]
    fn commits_template_escapes_history_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";
        let commits = CommitsTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            issues_enabled: true,
            branch: Some(payload.to_string()),
            branches: vec![BranchOptionView {
                name: payload.to_string(),
                url: payload.to_string(),
                is_current: true,
            }],
            files_url: payload.to_string(),
            commits: vec![CommitEntryView {
                id: payload.to_string(),
                short_id: payload.to_string(),
                summary: payload.to_string(),
                full_message: Some(payload.to_string()),
                author: payload.to_string(),
                date_label: payload.to_string(),
                is_merge: true,
                url: payload.to_string(),
                diff_url: payload.to_string(),
                signature: Some(CommitSignatureView {
                    is_valid: false,
                    is_unknown: true,
                    is_known_untrusted: false,
                    is_pending: false,
                    label: payload.to_string(),
                    detail: payload.to_string(),
                }),
            }],
            empty: false,
            prev_url: Some(payload.to_string()),
            next_url: Some(payload.to_string()),
            http_url: payload.to_string(),
            ssh_url: payload.to_string(),
        }
        .render_or_500();
        assert!(commits.contains(escaped));
        assert!(!commits.contains(payload));
        assert!(commits.contains("/repo/"));
        assert!(commits.contains("История коммитов"));
        assert!(commits.contains("<details"));
        assert!(commits.contains("<summary"));
        assert!(commits.contains("name=\"commit\""));
        assert!(commits.contains("/compare"));
    }

    fn sample_diff_summary(payload: &str) -> DiffSummaryView {
        DiffSummaryView {
            files: vec![FileDiffView {
                anchor: "diff-file-0".to_string(),
                path: payload.to_string(),
                old_path: Some(payload.to_string()),
                kind_class: "modified".to_string(),
                kind_label: payload.to_string(),
                additions: 2,
                deletions: 1,
                has_stats: true,
                hunks: vec![DiffHunkView {
                    header: payload.to_string(),
                    lines: vec![DiffLineView {
                        kind_class: "add".to_string(),
                        sign: "+".to_string(),
                        old_line: String::new(),
                        new_line: "2".to_string(),
                        text: payload.to_string(),
                    }],
                }],
                notice: Some(payload.to_string()),
            }],
            total_files: 1,
            additions: 2,
            deletions: 1,
            truncated: true,
        }
    }

    #[test]
    fn commit_diff_template_escapes_commit_and_diff_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";
        let page = CommitDiffTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            issues_enabled: true,
            commit_id: payload.to_string(),
            commit_short_id: payload.to_string(),
            summary: payload.to_string(),
            message: payload.to_string(),
            author: payload.to_string(),
            date_label: payload.to_string(),
            is_merge: true,
            signature: Some(CommitSignatureView {
                is_valid: true,
                is_unknown: false,
                is_known_untrusted: false,
                is_pending: false,
                label: payload.to_string(),
                detail: payload.to_string(),
            }),
            commit_url: payload.to_string(),
            history_url: payload.to_string(),
            note: Some(payload.to_string()),
            changes: sample_diff_summary(payload),
        }
        .render_or_500();
        assert!(page.contains(escaped));
        assert!(!page.contains(payload));
        assert!(page.contains("diff-line-add"));
        assert!(page.contains("<details class=\"diff-file\""));
        assert!(page.contains("<summary class=\"diff-file-head\""));
        assert!(page.contains("Файлы коммита"));
    }

    #[test]
    fn compare_template_escapes_selected_commits_and_diff_data() {
        let payload = r#"" onmouseover="alert(1)"#;
        let escaped = "&#34; onmouseover=&#34;alert(1)";
        let commit_ref = || CommitRefView {
            id: payload.to_string(),
            short_id: payload.to_string(),
            summary: payload.to_string(),
            author: payload.to_string(),
            date_label: payload.to_string(),
            url: payload.to_string(),
            diff_url: payload.to_string(),
        };
        let page = CompareTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            is_owner: true,
            issues_enabled: true,
            base: commit_ref(),
            head: commit_ref(),
            history_url: payload.to_string(),
            files_url: payload.to_string(),
            changes: sample_diff_summary(payload),
        }
        .render_or_500();
        assert!(page.contains(escaped));
        assert!(!page.contains(payload));
        assert!(page.contains("Сравнение коммитов"));
        assert!(page.contains("diff-line-add"));
    }

    #[test]
    fn formats_relative_time_labels() {
        let now = 1_800_000_000;
        assert_eq!(format_time_label(now, now), "только что");
        assert_eq!(format_time_label(now - 120, now), "2 мин назад");
        assert_eq!(format_time_label(now - 7_200, now), "2 ч назад");
        assert_eq!(format_time_label(now - 90_000, now), "вчера");
        assert_eq!(format_time_label(now - 259_200, now), "3 дн. назад");
        assert_eq!(format_time_label(now - 5_184_000, now), "2 мес. назад");
        assert_eq!(format_time_label(now - 63_072_000, now), "2 г. назад");
    }

    #[test]
    fn issue_templates_escape_issue_and_comment_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";

        let issues = IssuesTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            tabs: vec![IssueTabView {
                label: payload.to_string(),
                url: payload.to_string(),
                count: 7,
                active: true,
            }],
            issues: vec![IssueEntryView {
                number: 1,
                title: payload.to_string(),
                author: payload.to_string(),
                state_class: payload.to_string(),
                state_label: payload.to_string(),
                comments_label: payload.to_string(),
                created_label: payload.to_string(),
                updated_label: payload.to_string(),
                url: payload.to_string(),
            }],
            can_create: true,
            new_issue_url: payload.to_string(),
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
            prev_url: Some(payload.to_string()),
            next_url: Some(payload.to_string()),
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(issues.contains(escaped));
        assert!(!issues.contains(payload));
        assert!(issues.contains("Новый issue"));
        assert!(issues.contains("issue-badge"));

        let issue = IssueTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            number: 42,
            title: payload.to_string(),
            body: payload.to_string(),
            author: payload.to_string(),
            author_initial: payload.to_string(),
            state_class: payload.to_string(),
            state_label: payload.to_string(),
            is_closed: true,
            created_label: payload.to_string(),
            updated_label: payload.to_string(),
            closed_note: Some(payload.to_string()),
            comments: vec![IssueCommentView {
                id: payload.to_string(),
                author: payload.to_string(),
                author_initial: payload.to_string(),
                body: payload.to_string(),
                created_label: payload.to_string(),
                edited_label: Some(payload.to_string()),
                can_edit: true,
                edit_url: payload.to_string(),
                delete_url: payload.to_string(),
                revisions: vec![IssueCommentRevisionView {
                    number: 1,
                    edited_by: payload.to_string(),
                    edited_label: payload.to_string(),
                    additions: 1,
                    deletions: 1,
                    truncated: true,
                    hunks: sample_diff_summary(payload).files[0].hunks.clone(),
                }],
            }],
            can_modify: true,
            can_edit: true,
            edit_url: payload.to_string(),
            state_action: payload.to_string(),
            comment_action: payload.to_string(),
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(issue.contains(escaped));
        assert!(!issue.contains(payload));
        assert!(issue.contains("#42"));
        assert!(issue.contains("Переоткрыть"));
        assert!(issue.contains("Добавить комментарий"));
        assert!(issue.contains("comment-diff-tab"));
        assert!(issue.contains("Редактировать"));
    }

    #[test]
    fn issue_form_template_escapes_issue_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";
        let form = IssueFormTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            heading: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            submit_label: payload.to_string(),
            title_value: payload.to_string(),
            body_value: payload.to_string(),
            error: Some(payload.to_string()),
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
        }
        .render_or_500();
        assert!(form.contains(escaped));
        assert!(!form.contains(payload));
        assert!(form.contains(r#"name="title""#));
        assert!(form.contains(r#"name="body""#));
    }

    #[test]
    fn issue_comment_form_template_escapes_comment_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";
        let form = IssueCommentFormTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            number: 7,
            comment_author: payload.to_string(),
            heading: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            body_value: payload.to_string(),
            error: Some(payload.to_string()),
            issues_url: payload.to_string(),
            issue_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
        }
        .render_or_500();
        assert!(form.contains(escaped));
        assert!(!form.contains(payload));
        assert!(form.contains(r#"name="body""#));
        assert!(form.contains("Сохранить"));
    }

    #[test]
    fn issue_comment_form_escapes_attribute_breakout_quotes() {
        let payload = r#"" autofocus onfocus="alert(1)"#;
        let escaped = "&#34; autofocus onfocus=&#34;alert(1)";
        let form = IssueCommentFormTemplate {
            user: "alice".to_string(),
            avatar_initial: "A".to_string(),
            is_admin: false,
            owner: "alice".to_string(),
            repo: "repo".to_string(),
            is_private: false,
            is_owner: true,
            number: 1,
            comment_author: payload.to_string(),
            heading: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            body_value: payload.to_string(),
            error: Some(payload.to_string()),
            issues_url: payload.to_string(),
            issue_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
        }
        .render_or_500();
        assert!(form.contains(escaped));
        assert!(!form.contains(payload));
    }

    #[test]
    fn issue_templates_escape_attribute_breakout_quotes() {
        let payload = r#"" autofocus onfocus="alert(1)"#;
        let escaped = "&#34; autofocus onfocus=&#34;alert(1)";
        let form = IssueFormTemplate {
            user: "alice".to_string(),
            avatar_initial: "A".to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            is_owner: true,
            heading: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            submit_label: payload.to_string(),
            title_value: payload.to_string(),
            body_value: payload.to_string(),
            error: None,
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
        }
        .render_or_500();
        assert!(form.contains(escaped));
        assert!(!form.contains(payload));

        let issue = IssueTemplate {
            user: None,
            avatar_initial: "?".to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: false,
            is_owner: false,
            number: 1,
            title: payload.to_string(),
            body: payload.to_string(),
            author: payload.to_string(),
            author_initial: payload.to_string(),
            state_class: payload.to_string(),
            state_label: payload.to_string(),
            is_closed: false,
            created_label: payload.to_string(),
            updated_label: payload.to_string(),
            closed_note: Some(payload.to_string()),
            comments: Vec::new(),
            can_modify: false,
            can_edit: false,
            edit_url: payload.to_string(),
            state_action: payload.to_string(),
            comment_action: payload.to_string(),
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
            message: None,
            error: None,
        }
        .render_or_500();
        assert!(issue.contains(escaped));
        assert!(!issue.contains(payload));
        assert!(issue.contains("Войдите"));
    }

    #[test]
    fn pull_list_template_escapes_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";
        let pulls = PullsTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            issues_enabled: true,
            tabs: vec![PullTabView {
                label: payload.to_string(),
                url: payload.to_string(),
                count: 3,
                active: true,
            }],
            pulls: vec![PullEntryView {
                number: 5,
                title: payload.to_string(),
                author: payload.to_string(),
                state_class: payload.to_string(),
                state_label: payload.to_string(),
                branches_label: payload.to_string(),
                comments_label: payload.to_string(),
                created_label: payload.to_string(),
                updated_label: payload.to_string(),
                url: payload.to_string(),
            }],
            can_create: true,
            new_pull_url: payload.to_string(),
            pulls_url: payload.to_string(),
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
            prev_url: Some(payload.to_string()),
            next_url: Some(payload.to_string()),
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(pulls.contains(escaped));
        assert!(!pulls.contains(payload));
        assert!(pulls.contains("Новый pull request"));
        assert!(pulls.contains("Pull requests"));
    }

    #[test]
    fn fork_form_template_escapes_data() {
        let payload = r#"" autofocus onfocus="alert(1)"#;
        let escaped = "&#34; autofocus onfocus=&#34;alert(1)";
        let form = ForkFormTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            owners: vec![payload.to_string()],
            name_value: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(form.contains(escaped));
        assert!(!form.contains(payload));
        assert!(form.contains(r#"name="owner""#));
        assert!(form.contains(r#"name="name""#));
    }

    #[test]
    fn pull_template_escapes_data() {
        let payload = r#"<script>alert("xss")</script>"#;
        let escaped = "&#60;script&#62;alert(&#34;xss&#34;)&#60;/script&#62;";
        let pull = PullTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            issues_enabled: true,
            number: 8,
            title: payload.to_string(),
            body: payload.to_string(),
            author: payload.to_string(),
            author_initial: payload.to_string(),
            state_class: "open".to_string(),
            state_label: payload.to_string(),
            is_open: true,
            is_closed: false,
            is_merged: false,
            source_branch: payload.to_string(),
            target_branch: payload.to_string(),
            source_repo_label: Some(payload.to_string()),
            source_repo_url: Some(payload.to_string()),
            created_label: payload.to_string(),
            updated_label: payload.to_string(),
            closed_note: Some(payload.to_string()),
            merged_note: Some(payload.to_string()),
            merged_commit_short: Some(payload.to_string()),
            merged_commit_url: Some(payload.to_string()),
            comments: vec![IssueCommentView {
                id: payload.to_string(),
                author: payload.to_string(),
                author_initial: payload.to_string(),
                body: payload.to_string(),
                created_label: payload.to_string(),
                edited_label: Some(payload.to_string()),
                can_edit: true,
                edit_url: payload.to_string(),
                delete_url: payload.to_string(),
                revisions: vec![IssueCommentRevisionView {
                    number: 1,
                    edited_by: payload.to_string(),
                    edited_label: payload.to_string(),
                    additions: 1,
                    deletions: 1,
                    truncated: true,
                    hunks: sample_diff_summary(payload).files[0].hunks.clone(),
                }],
            }],
            can_modify: true,
            can_merge: true,
            can_edit: true,
            edit_url: payload.to_string(),
            state_action: payload.to_string(),
            merge_action: payload.to_string(),
            comment_action: payload.to_string(),
            pulls_url: payload.to_string(),
            issues_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
            changes: sample_diff_summary(payload),
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(pull.contains(escaped));
        assert!(!pull.contains(payload));
        assert!(pull.contains("#8"));
        assert!(pull.contains("Слить"));
        assert!(pull.contains("Добавить комментарий"));
        assert!(pull.contains("comment-diff-tab"));
        assert!(pull.contains("diff-line-add"));
    }

    #[test]
    fn pull_form_templates_escape_data() {
        let payload = r#"" autofocus onfocus="alert(1)"#;
        let escaped = "&#34; autofocus onfocus=&#34;alert(1)";
        let form = PullFormTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            heading: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            submit_label: payload.to_string(),
            is_edit: false,
            title_value: payload.to_string(),
            body_value: payload.to_string(),
            source_value: payload.to_string(),
            target_value: payload.to_string(),
            source_owner_value: payload.to_string(),
            source_repo_value: payload.to_string(),
            source_repo_label: Some(payload.to_string()),
            source_branches: vec![PullBranchOptionView {
                name: payload.to_string(),
                selected: true,
            }],
            target_branches: vec![PullBranchOptionView {
                name: payload.to_string(),
                selected: false,
            }],
            error: Some(payload.to_string()),
            pulls_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
        }
        .render_or_500();
        assert!(form.contains(escaped));
        assert!(!form.contains(payload));
        assert!(form.contains(r#"name="title""#));
        assert!(form.contains(r#"name="source_branch""#));
        assert!(form.contains(r#"name="target_branch""#));

        let edit_form = PullFormTemplate {
            user: "alice".to_string(),
            avatar_initial: "A".to_string(),
            is_admin: false,
            owner: "alice".to_string(),
            repo: "repo".to_string(),
            is_private: false,
            is_owner: true,
            heading: "Редактировать pull request".to_string(),
            action_url: "/repo/alice/repo/pulls/1/edit".to_string(),
            cancel_url: "/repo/alice/repo/pulls/1".to_string(),
            submit_label: "Сохранить".to_string(),
            is_edit: true,
            title_value: payload.to_string(),
            body_value: payload.to_string(),
            source_value: payload.to_string(),
            target_value: payload.to_string(),
            source_owner_value: "alice".to_string(),
            source_repo_value: "repo".to_string(),
            source_repo_label: Some(payload.to_string()),
            source_branches: Vec::new(),
            target_branches: Vec::new(),
            error: None,
            pulls_url: "/repo/alice/repo/pulls".to_string(),
            files_url: "/repo/alice/repo".to_string(),
            history_url: "/repo/alice/repo/commits".to_string(),
        }
        .render_or_500();
        assert!(edit_form.contains(escaped));
        assert!(!edit_form.contains(payload));
        assert!(!edit_form.contains(r#"name="source_branch""#));

        let comment_form = PullCommentFormTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: true,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: true,
            number: 2,
            comment_author: payload.to_string(),
            heading: payload.to_string(),
            action_url: payload.to_string(),
            cancel_url: payload.to_string(),
            body_value: payload.to_string(),
            error: Some(payload.to_string()),
            pulls_url: payload.to_string(),
            pull_url: payload.to_string(),
            files_url: payload.to_string(),
            history_url: payload.to_string(),
        }
        .render_or_500();
        assert!(comment_form.contains(escaped));
        assert!(!comment_form.contains(payload));
        assert!(comment_form.contains(r#"name="body""#));
    }

    #[test]
    fn admin_template_escapes_user_and_mirror_data() {
        let payload = r#"" onmouseover="alert(1)"#;
        let escaped = "&#34; onmouseover=&#34;alert(1)";
        let admin = AdminTemplate {
            user: "root".to_string(),
            avatar_initial: "R".to_string(),
            users: vec![AdminUserView {
                username: payload.to_string(),
                is_admin: true,
                public_keys: vec![payload.to_string()],
                gpg_keys: vec![gpg_key_info(payload)],
                is_self: false,
            }],
            repos: vec![AdminRepoView {
                owner: payload.to_string(),
                repo: payload.to_string(),
                path: payload.to_string(),
                is_private: true,
                has_mirror: true,
                mirror_enabled: true,
                mirror_url: Some(payload.to_string()),
                mirror_interval: Some(5),
                mirror_last_sync: Some(payload.to_string()),
                mirror_result: Some("error".to_string()),
                mirror_error: Some(payload.to_string()),
            }],
            organizations: vec![AdminOrgView {
                name: payload.to_string(),
                display_name: payload.to_string(),
                description: payload.to_string(),
                member_count: 1,
                repo_count: 1,
            }],
            owners: vec![payload.to_string()],
            mirror_interval: 60,
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(admin.contains(escaped));
        assert!(!admin.contains(payload));
        assert!(admin.contains("action=\"/admin/mirrors/auto\""));
        assert!(admin.contains("action=\"/admin/mirrors\""));
    }

    #[test]
    fn user_settings_template_escapes_user_and_keys() {
        let payload = r"</code><script>alert(1)</script>";
        let escaped = "&#60;/code&#62;&#60;script&#62;alert(1)&#60;/script&#62;";
        let page = UserSettingsTemplate {
            user: payload.to_string(),
            avatar_initial: "A".to_string(),
            is_admin: true,
            public_keys: vec![payload.to_string()],
            gpg_keys: vec![gpg_key_info(payload)],
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(page.contains(escaped));
        assert!(!page.contains(payload));
        assert!(page.contains("action=\"/settings/password\""));
        assert!(page.contains("action=\"/settings/keys/delete\""));
        assert!(page.contains("action=\"/settings/gpg-keys/delete\""));
    }

    #[test]
    fn organization_templates_escape_profile_and_members() {
        let payload = r#"<img src=x onerror="alert(1)">"#;
        let escaped = "&#60;img src=x onerror=&#34;alert(1)&#34;&#62;";
        let list = OrganizationsTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            organizations: vec![OrganizationCardView {
                name: payload.to_string(),
                display_name: payload.to_string(),
                description: payload.to_string(),
                avatar_url: Some(payload.to_string()),
                avatar_initial: payload.to_string(),
                member_count: 1,
                repo_count: 2,
                role_label: Some(payload.to_string()),
            }],
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(list.contains(escaped));
        assert!(!list.contains(payload));

        let page = OrganizationTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            name: payload.to_string(),
            display_name: payload.to_string(),
            description: payload.to_string(),
            avatar_url: Some(payload.to_string()),
            org_initial: payload.to_string(),
            role_label: Some(payload.to_string()),
            can_manage: true,
            can_create_repo: true,
            repos: vec![entry(payload)],
            members: vec![OrganizationMemberView {
                username: payload.to_string(),
                role: payload.to_string(),
                role_label: payload.to_string(),
            }],
            settings_url: payload.to_string(),
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(page.contains(escaped));
        assert!(!page.contains(payload));

        let settings = OrganizationSettingsTemplate {
            user: payload.to_string(),
            avatar_initial: payload.to_string(),
            is_admin: false,
            name: payload.to_string(),
            display_name: payload.to_string(),
            description: payload.to_string(),
            avatar_url: Some(payload.to_string()),
            org_initial: payload.to_string(),
            members: vec![OrganizationSettingsMemberView {
                username: payload.to_string(),
                role: payload.to_string(),
                role_label: payload.to_string(),
                is_self: true,
            }],
            available_users: vec![payload.to_string()],
            transfer_users: vec![payload.to_string()],
            can_delete: true,
            can_transfer: true,
            repo_count: 1,
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(settings.contains(escaped));
        assert!(!settings.contains(payload));
        assert!(settings.contains("action=\"/org/"));
    }

    fn gpg_key_info(payload: &str) -> GpgKeyInfo {
        GpgKeyInfo {
            fingerprint: payload.to_string(),
            fingerprint_hex: payload.to_string(),
            user_ids: vec![payload.to_string()],
            algorithm: payload.to_string(),
            created: payload.to_string(),
            expires: Some(payload.to_string()),
        }
    }
}
