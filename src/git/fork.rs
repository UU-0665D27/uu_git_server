//! Форки репозиториев: копирование bare-репозитория и перенос объектов
//! между репозиториями форк-сети без вызова системного `git`.

use crate::validate::{is_valid_repo_name, is_valid_username};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

fn is_temporary_entry(name: &str, in_objects: bool) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension == std::ffi::OsStr::new("lock"))
        || (in_objects && name.starts_with("tmp_"))
}

/// Рекурсивно копирует содержимое каталога в уже созданный `destination`,
/// пропуская `.lock`-файлы и незавершённые временные файлы внутри `objects/`.
/// Ветки/ссылки с именем `tmp_*` (вне `objects/`) сохраняются.
fn copy_directory_contents(
    source: &Path,
    destination: &Path,
    in_objects: bool,
) -> std::io::Result<()> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if is_temporary_entry(&name.to_string_lossy(), in_objects) {
            continue;
        }
        let file_type = entry.file_type()?;
        let target = destination.join(&name);
        if file_type.is_dir() {
            fs::create_dir(&target)?;
            let child_in_objects = in_objects || name == "objects";
            copy_directory_contents(&entry.path(), &target, child_in_objects)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &target)?;
        } else if file_type.is_symlink() {
            let resolved = fs::read_link(entry.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(resolved, &target)?;
            #[cfg(not(unix))]
            let _ = resolved;
        }
    }
    Ok(())
}

/// Создаёт форк bare-репозитория: копирует объекты и ссылки в новый путь.
///
/// Не перезаписывает существующий каталог. При ошибке удаляет недокопированный
/// каталог назначения.
pub fn fork_repository(
    repos_base: &Path,
    source_owner: &str,
    source_repo: &str,
    target_owner: &str,
    target_repo: &str,
) -> anyhow::Result<PathBuf> {
    if !is_valid_username(source_owner)
        || !is_valid_repo_name(source_repo)
        || !is_valid_username(target_owner)
        || !is_valid_repo_name(target_repo)
        || target_owner == "public"
    {
        anyhow::bail!("Недопустимый путь репозитория");
    }

    let source = repos_base.join(source_owner).join(source_repo);
    if !source.is_dir() {
        anyhow::bail!("Исходный репозиторий не найден");
    }
    let destination = repos_base.join(target_owner).join(target_repo);
    if destination.symlink_metadata().is_ok() {
        anyhow::bail!("Репозиторий уже существует");
    }

    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    // Атомарно занимаем путь: параллельное создание форка в тот же путь
    // должно завершиться ошибкой, а не перезаписью чужого репозитория.
    if let Err(error) = fs::create_dir(&destination) {
        anyhow::bail!("Репозиторий уже существует или каталог недоступен: {error}");
    }
    if let Err(error) = copy_directory_contents(&source, &destination, false) {
        let _ = fs::remove_dir_all(&destination);
        return Err(error.into());
    }
    Ok(destination)
}

fn decode_object<'a>(
    object: &'a gix::Object<'_>,
    hash: gix::hash::Kind,
) -> anyhow::Result<gix::objs::ObjectRef<'a>> {
    gix::objs::ObjectRef::from_bytes(&object.data, object.kind, hash)
        .map_err(|error| anyhow::anyhow!("Не удалось разобрать объект {}: {error}", object.id))
}

fn enqueue_dependencies(decoded: &gix::objs::ObjectRef<'_>, pending: &mut Vec<gix::ObjectId>) {
    match decoded {
        gix::objs::ObjectRef::Commit(commit) => {
            pending.push(commit.tree());
            pending.extend(commit.parents());
        }
        gix::objs::ObjectRef::Tree(tree) => {
            for entry in &tree.entries {
                // Gitlink-и (сабмодули) локально не хранятся.
                if !entry.mode.is_commit() {
                    pending.push(entry.oid.to_owned());
                }
            }
        }
        gix::objs::ObjectRef::Tag(tag) => pending.push(tag.target()),
        gix::objs::ObjectRef::Blob(_) => {}
    }
}

/// Проверяет наличие объекта и его зависимостей в целевом репозитории.
///
/// Недостающие объекты копируются из исходного репозитория
/// (только достижимые из `object_id`, без посторонних объектов).
/// Возвращает `true`, если копирование выполнялось.
pub fn ensure_object_present(
    source_repo: &Path,
    target_repo: &Path,
    object_id: gix::ObjectId,
) -> anyhow::Result<bool> {
    let source = gix::open(source_repo).map_err(|error| {
        anyhow::anyhow!("Не удалось открыть {}: {error}", source_repo.display())
    })?;
    let target = gix::open(target_repo).map_err(|error| {
        anyhow::anyhow!("Не удалось открыть {}: {error}", target_repo.display())
    })?;
    if target
        .try_find_object(object_id)
        .map_err(|error| anyhow::anyhow!("Не удалось проверить объект: {error}"))?
        .is_some()
    {
        return Ok(false);
    }

    let hash = source.object_hash();
    let mut discovered = HashSet::new();
    let mut order = Vec::new();
    let mut stack = vec![(object_id, false)];
    while let Some((id, exit)) = stack.pop() {
        if exit {
            order.push(id);
            continue;
        }
        if !discovered.insert(id) {
            continue;
        }
        if target
            .try_find_object(id)
            .map_err(|error| anyhow::anyhow!("Не удалось проверить объект {id}: {error}"))?
            .is_some()
        {
            continue;
        }
        let object = source
            .find_object(id)
            .map_err(|error| anyhow::anyhow!("Не удалось прочитать объект {id}: {error}"))?;
        let decoded = decode_object(&object, hash)?;
        let mut pending = Vec::new();
        enqueue_dependencies(&decoded, &mut pending);
        stack.push((id, true));
        for dependency in pending {
            if !discovered.contains(&dependency) {
                stack.push((dependency, false));
            }
        }
    }

    // Пишем в порядке зависимостей: корневой объект последним, чтобы при
    // ошибке в целевом репозитории не осталось «корня» без его истории.
    for id in order {
        let object = source
            .find_object(id)
            .map_err(|error| anyhow::anyhow!("Не удалось прочитать объект {id}: {error}"))?;
        let decoded = decode_object(&object, hash)?;
        let owned = decoded
            .into_owned()
            .map_err(|error| anyhow::anyhow!("Не удалось преобразовать объект {id}: {error}"))?;
        let written = target
            .write_object(owned)
            .map_err(|error| anyhow::anyhow!("Не удалось записать объект {id}: {error}"))?
            .detach();
        if written != id {
            anyhow::bail!("Идентификатор записанного объекта {written} не совпадает с {id}");
        }
    }
    Ok(true)
}

/// Возвращает id коммита, на который указывает `refs/heads/<branch>`.
pub fn branch_commit_id(repo_path: &Path, branch: &str) -> anyhow::Result<Option<gix::ObjectId>> {
    let repo = gix::open(repo_path)
        .map_err(|error| anyhow::anyhow!("Не удалось открыть {}: {error}", repo_path.display()))?;
    let full_name = format!("refs/heads/{branch}");
    let Ok(reference) = repo.find_reference(full_name.as_str()) else {
        return Ok(None);
    };
    match reference.try_id() {
        Some(id) => {
            let id = id.detach();
            if repo
                .try_find_object(id)
                .map_err(|error| anyhow::anyhow!("Не удалось проверить коммит: {error}"))?
                .is_none()
            {
                return Ok(None);
            }
            Ok(Some(id))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_commit(repo: &gix::Repository, message: &str) -> gix::ObjectId {
        let blob = repo.write_blob(b"hello\n").unwrap().detach();
        let tree = repo
            .write_object(&gix::objs::Tree {
                entries: vec![gix::objs::tree::Entry {
                    mode: gix::objs::tree::EntryKind::Blob.into(),
                    filename: "file.txt".into(),
                    oid: blob,
                }],
            })
            .unwrap()
            .detach();
        let signature = gix::actor::Signature {
            name: "Tester".into(),
            email: "tester@example.com".into(),
            time: gix::date::Time {
                seconds: 100,
                offset: 0,
            },
        };
        repo.write_object(&gix::objs::Commit {
            tree,
            parents: Vec::new().into(),
            author: signature.clone(),
            committer: signature,
            encoding: None,
            message: format!("{message}\n").into(),
            extra_headers: Vec::new(),
        })
        .unwrap()
        .detach()
    }

    #[test]
    fn forks_bare_repository_and_keeps_refs_and_objects() {
        let base = tempfile::tempdir().unwrap();
        let source_path = base.path().join("alice/repo");
        let repo = gix::init_bare(&source_path).unwrap();
        let commit = write_commit(&repo, "initial");
        repo.reference(
            "refs/heads/main",
            commit,
            gix::refs::transaction::PreviousValue::Any,
            "",
        )
        .unwrap();
        // Явно создаём временные файлы, которые не должны попасть в форк.
        std::fs::write(source_path.join("HEAD.lock"), b"lock").unwrap();
        std::fs::create_dir_all(source_path.join("objects/pack")).unwrap();
        std::fs::write(
            source_path.join("objects/pack/tmp_pack_partial"),
            b"partial",
        )
        .unwrap();
        std::fs::write(source_path.join("objects/pack/pack-real.pack"), b"pack").unwrap();
        // Ветка с префиксом `tmp_` — не временный файл и должна скопироваться.
        repo.reference(
            "refs/heads/tmp_feature",
            commit,
            gix::refs::transaction::PreviousValue::Any,
            "",
        )
        .unwrap();

        let forked = fork_repository(base.path(), "alice", "repo", "bob", "repo-fork").unwrap();
        assert_eq!(forked, base.path().join("bob/repo-fork"));
        assert!(!forked.join("HEAD.lock").exists());
        assert!(!forked.join("objects/pack/tmp_pack_partial").exists());
        assert!(forked.join("objects/pack/pack-real.pack").is_file());
        assert!(forked.join("refs/heads/tmp_feature").is_file());
        let fork_repo = gix::open(&forked).unwrap();
        let ref_id = fork_repo
            .find_reference("refs/heads/main")
            .unwrap()
            .id()
            .detach();
        assert_eq!(ref_id, commit);
        assert!(fork_repo.try_find_object(commit).unwrap().is_some());
        assert!(source_path.is_dir());
    }

    #[test]
    fn rejects_existing_destination_and_invalid_paths() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("alice/repo")).unwrap();
        std::fs::create_dir_all(base.path().join("bob/repo")).unwrap();
        assert!(fork_repository(base.path(), "alice", "repo", "bob", "repo").is_err());
        assert!(fork_repository(base.path(), "alice", "repo", "../eve", "x").is_err());
        assert!(fork_repository(base.path(), "alice", "missing", "bob", "x").is_err());
        assert!(fork_repository(base.path(), "alice", "repo", "public", "x").is_err());
    }

    #[test]
    fn copies_only_reachable_objects_between_repositories() {
        let base = tempfile::tempdir().unwrap();
        let source_path = base.path().join("alice/source");
        let target_path = base.path().join("alice/target");
        let source_repo = gix::init_bare(&source_path).unwrap();
        let _target_repo = gix::init_bare(&target_path).unwrap();
        let commit = write_commit(&source_repo, "new");
        source_repo
            .reference(
                "refs/heads/feature",
                commit,
                gix::refs::transaction::PreviousValue::Any,
                "",
            )
            .unwrap();
        let unreachable = source_repo.write_blob(b"unreachable").unwrap().detach();

        assert_eq!(
            branch_commit_id(&source_path, "feature").unwrap(),
            Some(commit)
        );
        assert!(ensure_object_present(&source_path, &target_path, commit).unwrap());
        let target_repo = gix::open(&target_path).unwrap();
        assert!(target_repo.try_find_object(commit).unwrap().is_some());
        assert!(target_repo.try_find_object(unreachable).unwrap().is_none());
        assert!(!ensure_object_present(&source_path, &target_path, commit).unwrap());
        assert_eq!(branch_commit_id(&target_path, "feature").unwrap(), None);
    }
}
