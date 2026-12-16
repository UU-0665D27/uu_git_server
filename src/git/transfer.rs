//! Перенос bare-репозитория между владельцами.

use crate::validate::{is_valid_repo_name, is_valid_username};
use std::path::{Path, PathBuf};

/// Перемещает каталог репозитория `repos_base/<owner>/<repo>` в
/// `repos_base/<new_owner>/<repo>`.
///
/// Возвращает новый путь. Не перезаписывает существующий репозиторий и
/// не позволяет перенести репозиторий самому себе.
pub fn move_repository(
    repos_base: &Path,
    owner: &str,
    repo: &str,
    new_owner: &str,
) -> anyhow::Result<PathBuf> {
    if !is_valid_username(owner) || !is_valid_repo_name(repo) {
        anyhow::bail!("Недопустимый путь репозитория");
    }
    if !is_valid_username(new_owner) || new_owner == "public" {
        anyhow::bail!("Недопустимое имя нового владельца");
    }
    if owner == new_owner {
        anyhow::bail!("Репозиторий уже принадлежит этому пользователю");
    }

    let source = repos_base.join(owner).join(repo);
    if !source.is_dir() {
        anyhow::bail!("Репозиторий не найден");
    }

    let destination_parent = repos_base.join(new_owner);
    let destination = destination_parent.join(repo);
    if destination.symlink_metadata().is_ok() {
        anyhow::bail!("У пользователя {new_owner} уже есть репозиторий {repo}");
    }

    std::fs::create_dir_all(&destination_parent)?;
    std::fs::rename(&source, &destination)?;

    // Убираем пустой каталог старого владельца, но не трогаем чужие файлы.
    let old_parent = repos_base.join(owner);
    if let Err(error) = std::fs::remove_dir(&old_parent)
        && error.kind() != std::io::ErrorKind::NotFound
        && error.kind() != std::io::ErrorKind::DirectoryNotEmpty
    {
        tracing::warn!(
            path = %old_parent.display(),
            "Failed to remove empty owner directory after repository transfer: {error}"
        );
    }

    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_repository_to_new_owner_and_removes_empty_owner_dir() {
        let base = tempfile::tempdir().unwrap();
        let source = base.path().join("alice/repo");
        std::fs::create_dir_all(source.join("objects")).unwrap();
        std::fs::write(source.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(source.join("objects/marker"), b"data").unwrap();

        let moved = move_repository(base.path(), "alice", "repo", "bob").unwrap();
        assert_eq!(moved, base.path().join("bob/repo"));
        assert!(!source.exists());
        assert!(!base.path().join("alice").exists());
        assert_eq!(
            std::fs::read(moved.join("objects/marker")).unwrap(),
            b"data"
        );
    }

    #[test]
    fn keeps_old_owner_dir_when_other_repositories_remain() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("alice/repo")).unwrap();
        std::fs::create_dir_all(base.path().join("alice/other")).unwrap();

        move_repository(base.path(), "alice", "repo", "bob").unwrap();
        assert!(base.path().join("alice/other").is_dir());
        assert!(base.path().join("bob/repo").is_dir());
    }

    #[test]
    fn rejects_existing_destination_and_invalid_targets() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("alice/repo")).unwrap();
        std::fs::create_dir_all(base.path().join("bob/repo")).unwrap();

        let conflict = move_repository(base.path(), "alice", "repo", "bob").unwrap_err();
        assert!(conflict.to_string().contains("уже есть"));
        assert!(base.path().join("alice/repo").is_dir());
        assert!(base.path().join("bob/repo").is_dir());

        assert!(move_repository(base.path(), "alice", "repo", "alice").is_err());
        assert!(move_repository(base.path(), "alice", "missing", "bob").is_err());
        assert!(move_repository(base.path(), "alice", "repo", "../eve").is_err());
        assert!(move_repository(base.path(), "alice", "repo", "public").is_err());
    }
}
