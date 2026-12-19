#![no_main]

use libfuzzer_sys::fuzz_target;
use std::fmt::Write as _;
use uu_git_server::gpg::GpgKeyInfo;
use uu_git_server::web::gui::templates::{
    AdminOrgView, AdminRepoView, AdminTemplate, AdminUserView, BlobTemplate, BranchOptionView,
    Breadcrumb, CommitDiffTemplate, CommitEntryView, CommitRefView, CommitSignatureView,
    CommitsTemplate, CompareTemplate, DashboardTemplate, DiffHunkView, DiffLineView,
    DiffSummaryView, ErrorTemplate, FileDiffView, FileEntryView, ForkFormTemplate, ForkLinkView,
    IssueCommentFormTemplate,
    IssueCommentRevisionView, IssueCommentView, IssueEntryView, IssueFormTemplate, IssueTabView,
    IssueTemplate, IssuesTemplate, LanguageView, LoginTemplate, MirrorView, OrganizationCardView,
    OrganizationMemberView, OrganizationSettingsMemberView, OrganizationSettingsTemplate,
    OrganizationTemplate, OrganizationsTemplate, PullBranchOptionView, PullCommentFormTemplate,
    PullEntryView, PullFormTemplate, PullTabView, PullTemplate, PullsTemplate, RegisterTemplate,
    RenderOr500, RepoActionView, RepoEntry, RepoViewTemplate, SettingsTemplate,
    UpstreamBranchView, UserSettingsTemplate,
};

const PREFIX: &str = "XSS_START_";
const SUFFIX: &str = "_XSS_END";

/// Точная копия того, как Askama экранирует HTML-спецсимволы.
fn askama_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '"' | '&' | '\'' | '<' | '>') {
            // Запись в String не может завершиться ошибкой.
            let _ = write!(out, "&#{};", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

fn has_html_special(input: &str) -> bool {
    input
        .chars()
        .any(|ch| matches!(ch, '"' | '&' | '\'' | '<' | '>'))
}

/// Проверяет, что значение с маркерами отрисовано ровно в экранированном виде
/// и (если в нём есть HTML-спецсимволы) нигде не попало в HTML сырым.
fn assert_escaped(rendered: &str, raw: &str, escaped: &str, context: &str) {
    assert!(
        rendered.contains(escaped),
        "escaped value missing in {context}: expected {escaped:?}"
    );
    if has_html_special(raw) {
        assert!(
            !rendered.contains(raw),
            "unescaped value in {context}: {raw:?}"
        );
    }
}

struct Payload {
    raw: String,
    escaped: String,
}

impl Payload {
    fn new(input: &str) -> Self {
        Self {
            raw: format!("{PREFIX}{input}{SUFFIX}"),
            escaped: format!("{PREFIX}{}{SUFFIX}", askama_escape(input)),
        }
    }
}

fn sample_repo_entry(raw: &str) -> RepoEntry {
    RepoEntry {
        path: raw.to_string(),
        http_url: raw.to_string(),
        ssh_url: raw.to_string(),
        public_http_url: raw.to_string(),
        public_ssh_url: raw.to_string(),
        is_private: false,
        access_label: raw.to_string(),
        languages: vec![LanguageView {
            name: raw.to_string(),
            percent: 100,
        }],
        languages_csv: raw.to_string(),
        updated_label: raw.to_string(),
        updated_ts: 0,
    }
}

fn sample_gpg_key(raw: &str) -> GpgKeyInfo {
    GpgKeyInfo {
        fingerprint: raw.to_string(),
        fingerprint_hex: raw.to_string(),
        user_ids: vec![raw.to_string()],
        algorithm: raw.to_string(),
        created: raw.to_string(),
        expires: Some(raw.to_string()),
    }
}

fn sample_diff_summary(raw: &str) -> DiffSummaryView {
    DiffSummaryView {
        files: vec![FileDiffView {
            anchor: raw.to_string(),
            path: raw.to_string(),
            old_path: Some(raw.to_string()),
            kind_class: raw.to_string(),
            kind_label: raw.to_string(),
            additions: 1,
            deletions: 1,
            has_stats: true,
            hunks: vec![DiffHunkView {
                header: raw.to_string(),
                lines: vec![DiffLineView {
                    kind_class: raw.to_string(),
                    sign: raw.to_string(),
                    old_line: raw.to_string(),
                    new_line: raw.to_string(),
                    text: raw.to_string(),
                }],
            }],
            notice: Some(raw.to_string()),
        }],
        total_files: 1,
        additions: 1,
        deletions: 1,
        truncated: true,
    }
}

fn fuzz_login(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Отражённая XSS: текст ошибки в формах входа/регистрации.
    let login = LoginTemplate {
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&login, &raw, &escaped, "login reflected error");
}

fn fuzz_register(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let register = RegisterTemplate {
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&register, &raw, &escaped, "register reflected error");
}

fn fuzz_error_page(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let error = ErrorTemplate {
        title: raw.clone(),
        message: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&error, &raw, &escaped, "error page");
}

fn fuzz_dashboard_error(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Отражённая XSS в дашборде (ошибка создания репозитория и т.п.).
    let dashboard_error = DashboardTemplate {
        user: None,
        avatar_initial: "?".to_string(),
        is_admin: false,
        repos: Vec::new(),
        languages: Vec::new(),
        organizations: Vec::new(),
        repo_owners: Vec::new(),
        message: None,
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(
        &dashboard_error,
        &raw,
        &escaped,
        "dashboard reflected error",
    );
}

fn fuzz_dashboard_stored(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Хранимая XSS: имя пользователя/владельца и поля репозиториев из БД/ФС.
    let entry = sample_repo_entry(&raw);
    let dashboard_stored = DashboardTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        repos: vec![entry.clone(), entry.clone()],
        languages: vec![raw.clone()],
        organizations: vec![OrganizationCardView {
            name: raw.clone(),
            display_name: raw.clone(),
            description: raw.clone(),
            avatar_url: Some(raw.clone()),
            avatar_initial: raw.clone(),
            member_count: 1,
            repo_count: 1,
            role_label: Some(raw.clone()),
        }],
        repo_owners: vec![raw.clone()],
        message: None,
        error: None,
    }
    .render_or_500();

    // Имя в навигации и сайдбаре, аватар, списки языков.
    assert_escaped(&dashboard_stored, &raw, &escaped, "dashboard stored user");
    // Поля репозиториев (path, http_url, ssh_url, languages, updated_label и data-атрибуты).
    assert_escaped(&dashboard_stored, &raw, &escaped, "dashboard stored repos");
}

fn fuzz_organizations(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Список организаций.
    let organizations = OrganizationsTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        organizations: vec![OrganizationCardView {
            name: raw.clone(),
            display_name: raw.clone(),
            description: raw.clone(),
            avatar_url: Some(raw.clone()),
            avatar_initial: raw.clone(),
            member_count: 1,
            repo_count: 1,
            role_label: Some(raw.clone()),
        }],
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&organizations, &raw, &escaped, "organizations list");
}

fn fuzz_organization_page(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Страница организации.
    let entry = sample_repo_entry(&raw);
    let organization_page = OrganizationTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        name: raw.clone(),
        display_name: raw.clone(),
        description: raw.clone(),
        avatar_url: Some(raw.clone()),
        org_initial: raw.clone(),
        role_label: Some(raw.clone()),
        can_manage: true,
        can_create_repo: true,
        repos: vec![entry.clone()],
        members: vec![OrganizationMemberView {
            username: raw.clone(),
            role: raw.clone(),
            role_label: raw.clone(),
        }],
        settings_url: raw.clone(),
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&organization_page, &raw, &escaped, "organization page");
}

fn fuzz_organization_settings(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let organization_settings = OrganizationSettingsTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: false,
        name: raw.clone(),
        display_name: raw.clone(),
        description: raw.clone(),
        avatar_url: Some(raw.clone()),
        org_initial: raw.clone(),
        members: vec![OrganizationSettingsMemberView {
            username: raw.clone(),
            role: raw.clone(),
            role_label: raw.clone(),
            is_self: true,
        }],
        available_users: vec![raw.clone()],
        transfer_users: vec![raw.clone()],
        can_delete: true,
        can_transfer: true,
        repo_count: 1,
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(
        &organization_settings,
        &raw,
        &escaped,
        "organization settings",
    );
}

fn fuzz_settings(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Страница настроек: имя, владелец, репозиторий, ветка, коллабораторы,
    // clone-URL и flash-сообщение.
    let settings = SettingsTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: false,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: false,
        default_branch: Some(raw.clone()),
        branches: vec![raw.clone()],
        collaborators: vec![raw.clone()],
        transfer_users: vec![raw.clone()],
        http_url: raw.clone(),
        ssh_url: raw.clone(),
        public_http_url: raw.clone(),
        public_ssh_url: raw.clone(),
        message: Some(raw.clone()),
        error: Some(raw.clone()),
        mirror: Some(MirrorView {
            url: raw.clone(),
            username: raw.clone(),
            enabled: true,
            sync_all_branches: false,
            branches: vec![raw.clone()],
            interval_minutes: Some(5),
            last_sync_label: Some(raw.clone()),
            last_result: Some("error".to_string()),
            last_error: Some(raw.clone()),
        }),
        upstream_branches: vec![UpstreamBranchView {
            name: raw.clone(),
            is_selected: false,
        }],
        branches_loaded: true,
        branches_error: Some(raw.clone()),
        global_mirror_interval: 60,
        actions: vec![RepoActionView {
            id: raw.clone(),
            title: raw.clone(),
            description: raw.clone(),
            enabled: true,
            action_url: raw.clone(),
        }],
    }
    .render_or_500();
    assert_escaped(&settings, &raw, &escaped, "settings page");
}

fn fuzz_repo_view(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Страница репозитория: имена файлов/каталогов, крошки, HEAD и clone-URL.
    let repo_view = RepoViewTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: false,
        is_owner: true,
        issues_enabled: true,
        branch: Some(raw.clone()),
        branches: vec![
            BranchOptionView {
                name: raw.clone(),
                url: raw.clone(),
                is_current: true,
            },
            BranchOptionView {
                name: "main".to_string(),
                url: "/repo/main".to_string(),
                is_current: false,
            },
        ],
        head_short_id: Some(raw.clone()),
        head_summary: Some(raw.clone()),
        head_commit_url: raw.clone(),
        history_url: raw.clone(),
        commit_diff_url: Some(raw.clone()),
        at_commit: true,
        breadcrumbs: vec![Breadcrumb {
            name: raw.clone(),
            url: raw.clone(),
        }],
        parent_url: Some(raw.clone()),
        entries: vec![FileEntryView {
            name: raw.clone(),
            url: raw.clone(),
            is_dir: false,
            is_submodule: false,
            size_label: raw.clone(),
        }],
        empty: false,
        http_url: raw.clone(),
        ssh_url: raw.clone(),
        public_http_url: raw.clone(),
        public_ssh_url: raw.clone(),
        fork_url: raw.clone(),
        upstream_pull_url: Some(raw.clone()),
        forked_from: Some(ForkLinkView {
            path: raw.clone(),
            url: raw.clone(),
        }),
        forks: vec![ForkLinkView {
            path: raw.clone(),
            url: raw.clone(),
        }],
    }
    .render_or_500();
    assert_escaped(&repo_view, &raw, &escaped, "repository page");
}

fn fuzz_blob(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Просмотр файла: имя, содержимое и уведомления.
    let blob = BlobTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: false,
        issues_enabled: true,
        branch: Some(raw.clone()),
        branches: vec![
            BranchOptionView {
                name: raw.clone(),
                url: raw.clone(),
                is_current: true,
            },
            BranchOptionView {
                name: "main".to_string(),
                url: "/repo/main".to_string(),
                is_current: false,
            },
        ],
        head_short_id: Some(raw.clone()),
        head_summary: Some(raw.clone()),
        head_commit_url: raw.clone(),
        history_url: raw.clone(),
        commit_diff_url: Some(raw.clone()),
        at_commit: true,
        breadcrumbs: vec![Breadcrumb {
            name: raw.clone(),
            url: raw.clone(),
        }],
        file_name: raw.clone(),
        size_label: raw.clone(),
        content: Some(raw.clone()),
        notice: raw.clone(),
        is_symlink: false,
        http_url: raw.clone(),
        ssh_url: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&blob, &raw, &escaped, "blob page");
}

fn fuzz_commits(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // История коммитов: сообщения, авторы, даты, ссылки.
    let commits = CommitsTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        issues_enabled: true,
        branch: Some(raw.clone()),
        branches: vec![BranchOptionView {
            name: raw.clone(),
            url: raw.clone(),
            is_current: true,
        }],
        files_url: raw.clone(),
        commits: vec![CommitEntryView {
            id: raw.clone(),
            short_id: raw.clone(),
            summary: raw.clone(),
            full_message: Some(raw.clone()),
            author: raw.clone(),
            date_label: raw.clone(),
            is_merge: true,
            url: raw.clone(),
            diff_url: raw.clone(),
            signature: Some(CommitSignatureView {
                is_valid: true,
                is_unknown: false,
                is_known_untrusted: false,
                is_pending: false,
                label: raw.clone(),
                detail: raw.clone(),
            }),
        }],
        empty: false,
        prev_url: Some(raw.clone()),
        next_url: Some(raw.clone()),
        http_url: raw.clone(),
        ssh_url: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&commits, &raw, &escaped, "commits page");
}

fn fuzz_commit_diff(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Diff коммита: пути, заголовки хунков, строки diff.
    let diff_summary = sample_diff_summary(&raw);
    let commit_diff = CommitDiffTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: false,
        issues_enabled: true,
        commit_id: raw.clone(),
        commit_short_id: raw.clone(),
        summary: raw.clone(),
        message: raw.clone(),
        author: raw.clone(),
        date_label: raw.clone(),
        is_merge: true,
        signature: Some(CommitSignatureView {
            is_valid: false,
            is_unknown: true,
            is_known_untrusted: false,
            is_pending: false,
            label: raw.clone(),
            detail: raw.clone(),
        }),
        commit_url: raw.clone(),
        history_url: raw.clone(),
        note: Some(raw.clone()),
        changes: diff_summary.clone(),
    }
    .render_or_500();
    assert_escaped(&commit_diff, &raw, &escaped, "commit diff page");
}

fn fuzz_compare(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Сравнение коммитов.
    let diff_summary = sample_diff_summary(&raw);
    let commit_ref = || CommitRefView {
        id: raw.clone(),
        short_id: raw.clone(),
        summary: raw.clone(),
        author: raw.clone(),
        date_label: raw.clone(),
        url: raw.clone(),
        diff_url: raw.clone(),
    };
    let compare = CompareTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: false,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        issues_enabled: true,
        base: commit_ref(),
        head: commit_ref(),
        history_url: raw.clone(),
        files_url: raw.clone(),
        changes: diff_summary,
    }
    .render_or_500();
    assert_escaped(&compare, &raw, &escaped, "compare page");
}

fn fuzz_issues(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Issues: список.
    let issues = IssuesTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        tabs: vec![IssueTabView {
            label: raw.clone(),
            url: raw.clone(),
            count: 1,
            active: true,
        }],
        issues: vec![IssueEntryView {
            number: 1,
            title: raw.clone(),
            author: raw.clone(),
            state_class: raw.clone(),
            state_label: raw.clone(),
            comments_label: raw.clone(),
            created_label: raw.clone(),
            updated_label: raw.clone(),
            url: raw.clone(),
        }],
        can_create: true,
        new_issue_url: raw.clone(),
        issues_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
        prev_url: Some(raw.clone()),
        next_url: Some(raw.clone()),
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&issues, &raw, &escaped, "issues list page");
}

fn fuzz_issue(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Issues: карточка issue с комментариями.
    let issue = IssueTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        number: 1,
        title: raw.clone(),
        body: raw.clone(),
        author: raw.clone(),
        author_initial: raw.clone(),
        state_class: raw.clone(),
        state_label: raw.clone(),
        is_closed: true,
        created_label: raw.clone(),
        updated_label: raw.clone(),
        closed_note: Some(raw.clone()),
        comments: vec![IssueCommentView {
            id: raw.clone(),
            author: raw.clone(),
            author_initial: raw.clone(),
            body: raw.clone(),
            created_label: raw.clone(),
            edited_label: Some(raw.clone()),
            can_edit: true,
            edit_url: raw.clone(),
            delete_url: raw.clone(),
            revisions: vec![IssueCommentRevisionView {
                number: 1,
                edited_by: raw.clone(),
                edited_label: raw.clone(),
                additions: 1,
                deletions: 1,
                truncated: false,
                hunks: vec![DiffHunkView {
                    header: raw.clone(),
                    lines: vec![DiffLineView {
                        kind_class: "add".to_string(),
                        sign: "+".to_string(),
                        old_line: String::new(),
                        new_line: "1".to_string(),
                        text: raw.clone(),
                    }],
                }],
            }],
        }],
        can_modify: true,
        can_edit: true,
        edit_url: raw.clone(),
        state_action: raw.clone(),
        comment_action: raw.clone(),
        issues_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&issue, &raw, &escaped, "issue page");
}

fn fuzz_issue_form(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Issues: форма создания/редактирования.
    let issue_form = IssueFormTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        heading: raw.clone(),
        action_url: raw.clone(),
        cancel_url: raw.clone(),
        submit_label: raw.clone(),
        title_value: raw.clone(),
        body_value: raw.clone(),
        error: Some(raw.clone()),
        issues_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&issue_form, &raw, &escaped, "issue form page");
}

fn fuzz_comment_form(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Issues: форма редактирования комментария.
    let comment_form = IssueCommentFormTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        number: 2,
        comment_author: raw.clone(),
        heading: raw.clone(),
        action_url: raw.clone(),
        cancel_url: raw.clone(),
        body_value: raw.clone(),
        error: Some(raw.clone()),
        issues_url: raw.clone(),
        issue_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&comment_form, &raw, &escaped, "issue comment form page");
}

fn fuzz_pulls(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let pulls = PullsTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        issues_enabled: true,
        tabs: vec![PullTabView {
            label: raw.clone(),
            url: raw.clone(),
            count: 1,
            active: true,
        }],
        pulls: vec![PullEntryView {
            number: 1,
            title: raw.clone(),
            author: raw.clone(),
            state_class: raw.clone(),
            state_label: raw.clone(),
            branches_label: raw.clone(),
            comments_label: raw.clone(),
            created_label: raw.clone(),
            updated_label: raw.clone(),
            url: raw.clone(),
        }],
        can_create: true,
        new_pull_url: raw.clone(),
        pulls_url: raw.clone(),
        issues_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
        prev_url: Some(raw.clone()),
        next_url: Some(raw.clone()),
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&pulls, &raw, &escaped, "pulls list page");
}

fn fuzz_pull(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let pull = PullTemplate {
        user: Some(raw.clone()),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        issues_enabled: true,
        number: 1,
        title: raw.clone(),
        body: raw.clone(),
        author: raw.clone(),
        author_initial: raw.clone(),
        state_class: raw.clone(),
        state_label: raw.clone(),
        is_open: true,
        is_closed: false,
        is_merged: false,
        source_branch: raw.clone(),
        target_branch: raw.clone(),
        source_repo_label: Some(raw.clone()),
        source_repo_url: Some(raw.clone()),
        created_label: raw.clone(),
        updated_label: raw.clone(),
        closed_note: Some(raw.clone()),
        merged_note: Some(raw.clone()),
        merged_commit_short: Some(raw.clone()),
        merged_commit_url: Some(raw.clone()),
        comments: vec![IssueCommentView {
            id: raw.clone(),
            author: raw.clone(),
            author_initial: raw.clone(),
            body: raw.clone(),
            created_label: raw.clone(),
            edited_label: Some(raw.clone()),
            can_edit: true,
            edit_url: raw.clone(),
            delete_url: raw.clone(),
            revisions: vec![IssueCommentRevisionView {
                number: 1,
                edited_by: raw.clone(),
                edited_label: raw.clone(),
                additions: 1,
                deletions: 1,
                truncated: false,
                hunks: sample_diff_summary(&raw).files[0].hunks.clone(),
            }],
        }],
        can_modify: true,
        can_merge: true,
        can_edit: true,
        edit_url: raw.clone(),
        state_action: raw.clone(),
        merge_action: raw.clone(),
        comment_action: raw.clone(),
        pulls_url: raw.clone(),
        issues_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
        changes: sample_diff_summary(&raw),
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&pull, &raw, &escaped, "pull page");
}

fn fuzz_pull_form(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let form = PullFormTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        heading: raw.clone(),
        action_url: raw.clone(),
        cancel_url: raw.clone(),
        submit_label: raw.clone(),
        is_edit: false,
        title_value: raw.clone(),
        body_value: raw.clone(),
        source_value: raw.clone(),
        target_value: raw.clone(),
        source_owner_value: raw.clone(),
        source_repo_value: raw.clone(),
        source_repo_label: Some(raw.clone()),
        source_branches: vec![PullBranchOptionView {
            name: raw.clone(),
            selected: true,
        }],
        target_branches: vec![PullBranchOptionView {
            name: raw.clone(),
            selected: false,
        }],
        error: Some(raw.clone()),
        pulls_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&form, &raw, &escaped, "pull form page");
}

fn fuzz_fork_form(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let form = ForkFormTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        owners: vec![raw.clone()],
        name_value: raw.clone(),
        action_url: raw.clone(),
        cancel_url: raw.clone(),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&form, &raw, &escaped, "fork form page");
}

fn fuzz_pull_comment_form(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    let form = PullCommentFormTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: true,
        owner: raw.clone(),
        repo: raw.clone(),
        is_private: true,
        is_owner: true,
        number: 1,
        comment_author: raw.clone(),
        heading: raw.clone(),
        action_url: raw.clone(),
        cancel_url: raw.clone(),
        body_value: raw.clone(),
        error: Some(raw.clone()),
        pulls_url: raw.clone(),
        pull_url: raw.clone(),
        files_url: raw.clone(),
        history_url: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&form, &raw, &escaped, "pull comment form page");
}

fn fuzz_admin(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Админка: логины, SSH/GPG-ключи, пути репозиториев, URL и ошибки зеркал.
    let gpg_key = sample_gpg_key(&raw);
    let admin = AdminTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        users: vec![AdminUserView {
            username: raw.clone(),
            is_admin: true,
            public_keys: vec![raw.clone()],
            gpg_keys: vec![gpg_key.clone()],
            is_self: false,
        }],
        repos: vec![AdminRepoView {
            owner: raw.clone(),
            repo: raw.clone(),
            path: raw.clone(),
            is_private: true,
            has_mirror: true,
            mirror_enabled: true,
            mirror_url: Some(raw.clone()),
            mirror_interval: Some(5),
            mirror_last_sync: Some(raw.clone()),
            mirror_result: Some("error".to_string()),
            mirror_error: Some(raw.clone()),
        }],
        organizations: vec![AdminOrgView {
            name: raw.clone(),
            display_name: raw.clone(),
            description: raw.clone(),
            member_count: 1,
            repo_count: 1,
        }],
        owners: vec![raw.clone()],
        mirror_interval: 60,
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&admin, &raw, &escaped, "admin page");
}

fn fuzz_user_settings(input: &str) {
    let Payload { raw, escaped } = Payload::new(input);
    // Личные настройки: логин, SSH/GPG-ключи, сообщения.
    let gpg_key = sample_gpg_key(&raw);
    let user_settings = UserSettingsTemplate {
        user: raw.clone(),
        avatar_initial: raw.clone(),
        is_admin: true,
        public_keys: vec![raw.clone()],
        gpg_keys: vec![gpg_key],
        message: Some(raw.clone()),
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&user_settings, &raw, &escaped, "user settings page");
}

/// Первый байт входа — номер сценария (по модулю `CASE_COUNT`), остальные
/// байты — UTF-8-строка-нагрузка для одного выбранного шаблона.
const CASE_COUNT: u8 = 25;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    // Ограничиваем размер, чтобы шаблоны не рендерили мегабайтные строки.
    if payload.len() > 4096 {
        return;
    }
    let Ok(input) = std::str::from_utf8(payload) else {
        return;
    };
    match selector % CASE_COUNT {
        0 => fuzz_login(input),
        1 => fuzz_register(input),
        2 => fuzz_error_page(input),
        3 => fuzz_dashboard_error(input),
        4 => fuzz_dashboard_stored(input),
        5 => fuzz_organizations(input),
        6 => fuzz_organization_page(input),
        7 => fuzz_organization_settings(input),
        8 => fuzz_settings(input),
        9 => fuzz_repo_view(input),
        10 => fuzz_blob(input),
        11 => fuzz_commits(input),
        12 => fuzz_commit_diff(input),
        13 => fuzz_compare(input),
        14 => fuzz_issues(input),
        15 => fuzz_issue(input),
        16 => fuzz_issue_form(input),
        17 => fuzz_comment_form(input),
        18 => fuzz_admin(input),
        19 => fuzz_user_settings(input),
        20 => fuzz_pulls(input),
        21 => fuzz_pull(input),
        22 => fuzz_pull_form(input),
        23 => fuzz_pull_comment_form(input),
        24 => fuzz_fork_form(input),
        _ => {}
    }
});
