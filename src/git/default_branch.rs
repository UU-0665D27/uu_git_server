//! Определение ветки по умолчанию у bare-репозитория.
//!
//! `HEAD` может указывать на несуществующую ветку: например, репозиторий создан
//! с `HEAD -> refs/heads/main`, а запушен только `master`. Раньше такие
//! репозитории выглядели пустыми в GUI и не клонировались с рабочей копией.
//!
//! Правило: если цель `HEAD` существует — используем её; иначе берём реальную
//! ветку: сначала `master`, затем `main`, затем первую по алфавиту.

use gix::bstr::ByteSlice;
use std::path::Path;

/// Ветка, которую сервер считает веткой по умолчанию.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultBranch {
    /// Короткое имя, например `master`.
    pub name: String,
    /// Полное имя ссылки, например `refs/heads/master`.
    pub full_name: String,
    /// Коммит, на который указывает ветка.
    pub commit_id: gix::ObjectId,
}

impl DefaultBranch {
    /// Значение возможности `symref` для рекламы: `HEAD:refs/heads/master`.
    #[must_use]
    pub fn symref(&self) -> String {
        format!("HEAD:{}", self.full_name)
    }
}

/// Читает цель символической ссылки `HEAD`, если она есть.
fn head_target(repo: &gix::Repository) -> Option<String> {
    let head = std::fs::read_to_string(repo.path().join("HEAD")).ok()?;
    let target = head.trim().strip_prefix("ref: ")?;
    Some(target.trim().to_string())
}

/// Возвращает ветку по умолчанию или `None` для пустого репозитория.
#[must_use]
pub fn resolve(repo: &gix::Repository) -> Option<DefaultBranch> {
    if let Ok(id) = repo.head_id() {
        let commit_id = id.detach();
        let (name, full_name) = head_target(repo).map_or_else(
            || ("HEAD".to_string(), "HEAD".to_string()),
            |target| {
                let name = target
                    .strip_prefix("refs/heads/")
                    .unwrap_or(&target)
                    .to_string();
                (name, target)
            },
        );
        return Some(DefaultBranch {
            name,
            full_name,
            commit_id,
        });
    }

    // HEAD не разрешается в коммит — ищем существующую ветку.
    let mut branches = Vec::new();
    let platform = repo.references().ok()?;
    let iter = platform.prefixed("refs/heads/").ok()?;
    for reference in iter.flatten() {
        let Some(id) = reference.try_id() else {
            continue;
        };
        let full_name = reference.name().as_bstr().to_str_lossy().into_owned();
        let Some(short) = full_name.strip_prefix("refs/heads/") else {
            continue;
        };
        branches.push(DefaultBranch {
            name: short.to_string(),
            full_name,
            commit_id: id.detach(),
        });
    }
    branches.sort_by(|a, b| a.name.cmp(&b.name));

    ["master", "main"]
        .iter()
        .find_map(|preferred| {
            branches
                .iter()
                .find(|branch| branch.name == *preferred)
                .cloned()
        })
        .or_else(|| branches.into_iter().next())
}

/// Короткое имя ветки по умолчанию для GUI.
#[must_use]
pub fn name(path: &Path) -> Option<String> {
    let repo = gix::open(path).ok()?;
    resolve(&repo).map(|branch| branch.name)
}

/// Короткие имена локальных веток (`refs/heads/*`), отсортированные по алфавиту.
#[must_use]
pub fn branch_names(repo: &gix::Repository) -> Vec<String> {
    let Ok(platform) = repo.references() else {
        return Vec::new();
    };
    let Ok(iter) = platform.prefixed("refs/heads/") else {
        return Vec::new();
    };
    let mut branches = Vec::new();
    for reference in iter.flatten() {
        if reference.try_id().is_none() {
            continue;
        }
        let full_name = reference.name().as_bstr().to_str_lossy().into_owned();
        if let Some(short) = full_name.strip_prefix("refs/heads/") {
            branches.push(short.to_string());
        }
    }
    branches.sort();
    branches.dedup();
    branches
}

/// Список локальных веток репозитория для страницы настроек.
#[must_use]
pub fn local_branches(path: &Path) -> Vec<String> {
    let Ok(repo) = gix::open(path) else {
        return Vec::new();
    };
    branch_names(&repo)
}

/// Переставляет `HEAD` на выбранную существующую локальную ветку.
///
/// Имя ветки проверяется по реальным `refs/heads/*`, поэтому в `HEAD` нельзя
/// записать произвольную строку.
pub fn set(path: &Path, branch: &str) -> Result<(), String> {
    let repo = gix::open(path).map_err(|e| format!("Не удалось открыть репозиторий: {e}"))?;
    let full_name = format!("refs/heads/{branch}");
    let reference = repo
        .find_reference(full_name.as_str())
        .map_err(|_| format!("Ветка '{branch}' не найдена"))?;
    let Some(id) = reference.try_id() else {
        return Err(format!("Ветка '{branch}' не найдена"));
    };
    repo.find_commit(id.detach())
        .map_err(|_| format!("Ветка '{branch}' не указывает на коммит"))?;
    let head_path = repo.path().join("HEAD");
    std::fs::write(&head_path, format!("ref: {full_name}\n"))
        .map_err(|e| format!("Не удалось обновить HEAD: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_commit(repo: &gix::Repository) -> gix::ObjectId {
        let tree = repo
            .write_object(gix::objs::Tree::default())
            .unwrap()
            .detach();
        repo.new_commit("msg", tree, gix::commit::NO_PARENT_IDS)
            .unwrap()
            .id
    }

    fn temp_repo(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "uu_git_server_default_branch_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        gix::init_bare(&dir).expect("init bare repo");
        dir
    }

    #[test]
    fn resolves_head_target_when_it_exists() {
        let dir = temp_repo("existing");
        let repo = gix::open(&dir).unwrap();
        let commit = test_commit(&repo);
        repo.reference(
            "refs/heads/main",
            commit,
            gix::refs::transaction::PreviousValue::MustNotExist,
            "",
        )
        .unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let branch = resolve(&repo).expect("branch");
        assert_eq!(branch.name, "main");
        assert_eq!(branch.full_name, "refs/heads/main");
        assert_eq!(branch.symref(), "HEAD:refs/heads/main");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_master_when_head_is_dangling() {
        let dir = temp_repo("dangling");
        let repo = gix::open(&dir).unwrap();
        let commit = test_commit(&repo);
        repo.reference(
            "refs/heads/master",
            commit,
            gix::refs::transaction::PreviousValue::MustNotExist,
            "",
        )
        .unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let branch = resolve(&repo).expect("branch");
        assert_eq!(branch.name, "master");
        assert_eq!(name(&dir).as_deref(), Some("master"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_updates_head_only_to_existing_branch() {
        let dir = temp_repo("set");
        let repo = gix::open(&dir).unwrap();
        let commit = test_commit(&repo);
        for branch in ["main", "dev"] {
            let ref_name = format!("refs/heads/{branch}");
            repo.reference(
                ref_name.as_str(),
                commit,
                gix::refs::transaction::PreviousValue::MustNotExist,
                "",
            )
            .unwrap();
        }
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        set(&dir, "dev").unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("HEAD")).unwrap(),
            "ref: refs/heads/dev\n"
        );
        assert_eq!(name(&dir).as_deref(), Some("dev"));
        assert_eq!(
            local_branches(&dir),
            vec!["dev".to_string(), "main".to_string()]
        );

        assert!(set(&dir, "missing").is_err());
        assert!(set(&dir, "refs/heads/main").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("HEAD")).unwrap(),
            "ref: refs/heads/dev\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_repository_has_no_default_branch() {
        let dir = temp_repo("empty");
        let repo = gix::open(&dir).unwrap();
        assert!(resolve(&repo).is_none());
        assert!(name(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
