//! Общие проверки и разбор путей репозиториев.
//!
//! Все функции здесь чистые (не обращаются к файловой системе и БД),
//! поэтому их легко тестировать юнит-тестами и фаззить.

pub const MAX_USERNAME_LEN: usize = 64;
pub const MAX_REPO_NAME_LEN: usize = 100;

const fn is_allowed_repo_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// Проверяет синтаксис имени пользователя (владельца репозитория).
///
/// Зарезервированное имя `public` проверяется отдельно в месте регистрации,
/// чтобы старые данные и служебные проверки могли его обрабатывать.
#[must_use]
pub fn is_valid_username(username: &str) -> bool {
    if username.is_empty() || username.len() > MAX_USERNAME_LEN {
        return false;
    }
    if username.starts_with('.') || username.ends_with('.') {
        return false;
    }
    username.chars().all(is_allowed_repo_char)
}

/// Проверяет синтаксис имени репозитория.
#[must_use]
pub fn is_valid_repo_name(repo: &str) -> bool {
    if repo.is_empty() || repo.len() > MAX_REPO_NAME_LEN {
        return false;
    }
    if repo.starts_with('.') || repo.ends_with('.') {
        return false;
    }
    repo.chars().all(is_allowed_repo_char)
}

/// Разбирает путь `owner/repo` без ведущих и завершающих слешей.
///
/// Возвращает `None`, если сегментов не два или хотя бы один из них
/// не проходит проверку (включая `..`, `.` и любые спецсимволы).
/// Результат безопасен для `repos_base.join(format!("{owner}/{repo}"))`.
#[must_use]
pub fn parse_repo_path(path: &str) -> Option<(&str, &str)> {
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    let owner = segments.next()?;
    let repo = segments.next()?;
    if segments.next().is_some() {
        return None;
    }
    if !is_valid_username(owner) || !is_valid_repo_name(repo) {
        return None;
    }
    Some((owner, repo))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_username_cases() {
        for name in ["alice", "alice-1", "a_b.c", "A0"] {
            assert!(is_valid_username(name), "{name} must be valid");
        }
        for name in ["", ".alice", "alice.", "a/b", "a b", "алиса", ".."] {
            assert!(!is_valid_username(name), "{name} must be invalid");
        }
    }

    #[test]
    fn valid_repo_name_cases() {
        for name in ["repo", "repo.git", "my_repo-2"] {
            assert!(is_valid_repo_name(name), "{name} must be valid");
        }
        for name in ["", ".hidden", "repo.", "../x", "a b", "репо"] {
            assert!(!is_valid_repo_name(name), "{name} must be invalid");
        }
    }

    #[test]
    fn parse_repo_path_accepts_owner_and_repo() {
        assert_eq!(
            parse_repo_path("alice/myrepo.git"),
            Some(("alice", "myrepo.git"))
        );
        assert_eq!(
            parse_repo_path("/alice/myrepo.git/"),
            Some(("alice", "myrepo.git"))
        );
    }

    #[test]
    fn parse_repo_path_rejects_traversal_and_extra_segments() {
        for path in [
            "",
            "alice",
            "alice/",
            "/alice",
            "alice/repo/extra",
            "../secret",
            "alice/..",
            "alice/.",
            "alice/../secret",
            "..%2fsecret/repo",
            "alice/repo\0",
            "alice/repo?x",
        ] {
            assert!(parse_repo_path(path).is_none(), "{path:?} must be rejected");
        }
    }

    #[test]
    fn parsed_path_stays_inside_base() {
        let (owner, repo) = parse_repo_path("alice/repo").unwrap();
        let base = std::path::Path::new("/srv/git");
        let full = base.join(owner).join(repo);
        assert!(full.starts_with(base));
    }
}
