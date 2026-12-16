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
    pub is_private: bool,
    pub is_owner: bool,
    pub languages: Vec<LanguageView>,
    pub languages_csv: String,
    pub updated_label: String,
    pub updated_ts: i64,
}

#[derive(Template)]
#[template(path = "gui/dashboard.html")]
pub struct DashboardTemplate {
    pub user: Option<String>,
    pub avatar_initial: String,
    pub is_admin: bool,
    pub repos: Vec<RepoEntry>,
    pub languages: Vec<String>,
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
    pub branch: Option<String>,
    pub branches: Vec<BranchOptionView>,
    pub head_short_id: Option<String>,
    pub head_summary: Option<String>,
    pub head_commit_url: String,
    pub history_url: String,
    pub at_commit: bool,
    pub breadcrumbs: Vec<Breadcrumb>,
    pub parent_url: Option<String>,
    pub entries: Vec<FileEntryView>,
    /// В репозитории ещё нет ни одного коммита.
    pub empty: bool,
    pub http_url: String,
    pub ssh_url: String,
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
    pub branch: Option<String>,
    pub branches: Vec<BranchOptionView>,
    pub head_short_id: Option<String>,
    pub head_summary: Option<String>,
    pub head_commit_url: String,
    pub history_url: String,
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

/// Статус GPG-подписи коммита для списка истории.
#[derive(Clone)]
pub struct CommitSignatureView {
    pub is_valid: bool,
    pub is_unknown: bool,
    pub label: String,
    pub detail: String,
}

/// Коммит в списке истории.
#[derive(Clone)]
pub struct CommitEntryView {
    pub short_id: String,
    pub summary: String,
    /// Дополнительный текст сообщения, который не помещается в строку-заголовок.
    pub full_message: Option<String>,
    pub author: String,
    pub date_label: String,
    pub is_merge: bool,
    pub url: String,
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
    pub message: Option<String>,
    pub error: Option<String>,
    pub mirror: Option<MirrorView>,
    pub upstream_branches: Vec<UpstreamBranchView>,
    pub branches_loaded: bool,
    pub branches_error: Option<String>,
    pub global_mirror_interval: u64,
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

#[derive(Template)]
#[template(path = "gui/admin.html")]
pub struct AdminTemplate {
    pub user: String,
    pub avatar_initial: String,
    pub users: Vec<AdminUserView>,
    pub repos: Vec<AdminRepoView>,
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
            is_private: false,
            is_owner: true,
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
            message: Some(payload.to_string()),
            error: None,
            mirror: None,
            upstream_branches: Vec::new(),
            branches_loaded: false,
            branches_error: None,
            global_mirror_interval: 60,
        }
        .render_or_500();
        assert!(settings.contains(escaped));
        assert!(!settings.contains(payload));
    }

    #[test]
    fn templates_escape_repo_and_blob_values() {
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
        }
        .render_or_500();
        assert!(repo_view.contains(escaped));
        assert!(!repo_view.contains(payload));

        let blob = BlobTemplate {
            user: Some(payload.to_string()),
            avatar_initial: payload.to_string(),
            is_admin: false,
            owner: payload.to_string(),
            repo: payload.to_string(),
            is_private: true,
            is_owner: false,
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
            branch: None,
            branches: Vec::new(),
            head_short_id: None,
            head_summary: None,
            head_commit_url: String::new(),
            history_url: payload.to_string(),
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
            branch: None,
            branches: Vec::new(),
            head_short_id: None,
            head_summary: None,
            head_commit_url: String::new(),
            history_url: payload.to_string(),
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
            branch: Some(payload.to_string()),
            branches: vec![BranchOptionView {
                name: payload.to_string(),
                url: payload.to_string(),
                is_current: true,
            }],
            files_url: payload.to_string(),
            commits: vec![CommitEntryView {
                short_id: payload.to_string(),
                summary: payload.to_string(),
                full_message: Some(payload.to_string()),
                author: payload.to_string(),
                date_label: payload.to_string(),
                is_merge: true,
                url: payload.to_string(),
                signature: Some(CommitSignatureView {
                    is_valid: false,
                    is_unknown: true,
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
            mirror_interval: 60,
            message: Some(payload.to_string()),
            error: Some(payload.to_string()),
        }
        .render_or_500();
        assert!(admin.contains(escaped));
        assert!(!admin.contains(payload));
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
