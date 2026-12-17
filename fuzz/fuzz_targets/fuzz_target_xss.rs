#![no_main]

use libfuzzer_sys::fuzz_target;
use std::fmt::Write as _;
use uu_git_server::gpg::GpgKeyInfo;
use uu_git_server::web::gui::templates::{
    AdminOrgView, AdminRepoView, AdminTemplate, AdminUserView, BlobTemplate, BranchOptionView,
    Breadcrumb, CommitDiffTemplate, CommitEntryView, CommitRefView, CommitSignatureView,
    CommitsTemplate, CompareTemplate, DashboardTemplate, DiffHunkView, DiffLineView,
    DiffSummaryView, ErrorTemplate, FileDiffView, FileEntryView, IssueCommentFormTemplate,
    IssueCommentRevisionView, IssueCommentView, IssueEntryView, IssueFormTemplate, IssueTabView,
    IssueTemplate, IssuesTemplate, LanguageView, LoginTemplate, MirrorView,
    OrganizationCardView, OrganizationMemberView, OrganizationSettingsMemberView,
    OrganizationSettingsTemplate, OrganizationTemplate, OrganizationsTemplate, RegisterTemplate,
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

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    // Ограничиваем размер, чтобы шаблоны не рендерили мегабайтные строки.
    if input.len() > 4096 {
        return;
    }

    let raw = format!("{PREFIX}{input}{SUFFIX}");
    let escaped = format!("{PREFIX}{}{SUFFIX}", askama_escape(input));

    // Отражённая XSS: текст ошибки в формах входа/регистрации.
    let login = LoginTemplate {
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&login, &raw, &escaped, "login reflected error");

    let register = RegisterTemplate {
        error: Some(raw.clone()),
    }
    .render_or_500();
    assert_escaped(&register, &raw, &escaped, "register reflected error");

    let error = ErrorTemplate {
        title: raw.clone(),
        message: raw.clone(),
    }
    .render_or_500();
    assert_escaped(&error, &raw, &escaped, "error page");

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

    // Хранимая XSS: имя пользователя/владельца и поля репозиториев из БД/ФС.
    let entry = RepoEntry {
        path: raw.clone(),
        http_url: raw.clone(),
        ssh_url: raw.clone(),
        public_http_url: raw.clone(),
        public_ssh_url: raw.clone(),
        is_private: false,
        access_label: raw.clone(),
        languages: vec![LanguageView {
            name: raw.clone(),
            percent: 100,
        }],
        languages_csv: raw.clone(),
        updated_label: raw.clone(),
        updated_ts: 0,
    };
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

    // Организации: список, страница и настройки.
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
    }
    .render_or_500();
    assert_escaped(&repo_view, &raw, &escaped, "repository page");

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

    // Diff коммита и сравнение коммитов: пути, заголовки хунков, строки diff.
    let diff_summary = DiffSummaryView {
        files: vec![FileDiffView {
            anchor: raw.clone(),
            path: raw.clone(),
            old_path: Some(raw.clone()),
            kind_class: raw.clone(),
            kind_label: raw.clone(),
            additions: 1,
            deletions: 1,
            has_stats: true,
            hunks: vec![DiffHunkView {
                header: raw.clone(),
                lines: vec![DiffLineView {
                    kind_class: raw.clone(),
                    sign: raw.clone(),
                    old_line: raw.clone(),
                    new_line: raw.clone(),
                    text: raw.clone(),
                }],
            }],
            notice: Some(raw.clone()),
        }],
        total_files: 1,
        additions: 1,
        deletions: 1,
        truncated: true,
    };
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

    // Issues: список, карточка issue с комментариями и форма.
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

    // Админка: логины, SSH/GPG-ключи, пути репозиториев, URL и ошибки зеркал.
    let gpg_key = GpgKeyInfo {
        fingerprint: raw.clone(),
        fingerprint_hex: raw.clone(),
        user_ids: vec![raw.clone()],
        algorithm: raw.clone(),
        created: raw.clone(),
        expires: Some(raw.clone()),
    };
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

    // Личные настройки: логин, SSH/GPG-ключи, сообщения.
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
});
