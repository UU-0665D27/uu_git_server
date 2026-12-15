#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::Path;
use uu_git_server::{
    auth::parse_basic_auth, ssh::parse_git_command, validate::parse_repo_path,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    // SSH exec: если команда разобрана, путь обязан быть безопасным и валидным.
    if let Some((_, repo)) = parse_git_command(text) {
        let (owner, repo_name) = parse_repo_path(&repo)
            .unwrap_or_else(|| panic!("SSH parser produced invalid repo {repo:?} from {text:?}"));
        let full = Path::new("/srv/git").join(owner).join(repo_name);
        assert!(full.starts_with("/srv/git"));
    }

    // HTTP/GUI путь: результат всегда остаётся внутри базовой директории.
    if let Some((owner, repo)) = parse_repo_path(text) {
        assert!(!owner.is_empty() && !repo.is_empty());
        assert!(owner != "." && owner != "..");
        assert!(repo != "." && repo != "..");
        let full = Path::new("/srv/git").join(owner).join(repo);
        assert!(full.starts_with("/srv/git"));
    }

    // Basic Auth парсер не должен паниковать на произвольном заголовке.
    let _ = parse_basic_auth(text);
});
