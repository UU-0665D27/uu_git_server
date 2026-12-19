//! Нативное слияние веток для pull request через `gix`.
//!
//! Системный `git` не вызывается: merge-base, трёхстороннее слияние
//! деревьев, запись merge-коммита и обновление `refs/heads/<target>`
//! выполняются in-process.

use gix::bstr::BStr;
use std::{fmt, path::Path};

/// Ошибка слияния pull request.
#[derive(Debug)]
pub enum MergeError {
    /// Исходная ветка не найдена.
    SourceBranchNotFound,
    /// Целевая ветка не найдена.
    TargetBranchNotFound,
    /// Ветки не имеют общей истории.
    NoMergeBase,
    /// Обнаружены неразрешённые конфликты.
    Conflict,
    /// Прочая ошибка `gix`/файловой системы.
    Git(String),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceBranchNotFound => f.write_str("Исходная ветка не найдена"),
            Self::TargetBranchNotFound => f.write_str("Целевая ветка не найдена"),
            Self::NoMergeBase => f.write_str("У веток нет общей истории"),
            Self::Conflict => f.write_str("Обнаружены конфликты слияния"),
            Self::Git(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for MergeError {}

fn branch_commit_id(repo: &gix::Repository, branch: &str) -> Result<gix::ObjectId, MergeError> {
    let full_name = format!("refs/heads/{branch}");
    let reference = repo
        .find_reference(full_name.as_str())
        .map_err(|_| MergeError::Git(format!("Ветка '{branch}' не найдена")))?;
    reference
        .try_id()
        .map(gix::Id::detach)
        .ok_or_else(|| MergeError::Git(format!("Ветка '{branch}' не указывает на коммит")))
}

fn has_merge_base(
    repo: &gix::Repository,
    target_id: gix::ObjectId,
    source_id: gix::ObjectId,
) -> Result<bool, MergeError> {
    repo.merge_base(target_id, source_id)
        .map(|base| base.is_some())
        .map_err(|error| MergeError::Git(error.to_string()))
}

/// Сливает `source_branch` в `target_branch`, создавая merge-коммит.
///
/// При конфликтах не изменяет целевую ветку и возвращает
/// [`MergeError::Conflict`]. Возвращает SHA созданного merge-коммита.
fn merge_commit_ids(
    repo: &gix::Repository,
    source_id: gix::ObjectId,
    source_label: &str,
    target_branch: &str,
    actor: &str,
    message: &str,
    now: i64,
) -> Result<String, MergeError> {
    let target_id =
        branch_commit_id(repo, target_branch).map_err(|_| MergeError::TargetBranchNotFound)?;

    if !has_merge_base(repo, target_id, source_id)? {
        return Err(MergeError::NoMergeBase);
    }

    let options = repo
        .tree_merge_options()
        .map_err(|error| MergeError::Git(error.to_string()))?;
    let labels = gix::merge::blob::builtin_driver::text::Labels {
        ancestor: Some(BStr::new("base")),
        current: Some(BStr::new(target_branch)),
        other: Some(BStr::new(source_label)),
    };
    let mut outcome = repo
        .merge_commits(target_id, source_id, labels, options.into())
        .map_err(|error| MergeError::Git(error.to_string()))?;
    if outcome
        .tree_merge
        .has_unresolved_conflicts(gix::merge::tree::TreatAsUnresolved::default())
    {
        return Err(MergeError::Conflict);
    }
    let tree_id = outcome
        .tree_merge
        .tree
        .write()
        .map_err(|error| MergeError::Git(error.to_string()))?;

    let signature = gix::actor::Signature {
        name: actor.into(),
        email: format!("{actor}@uu-git-server.local").into(),
        time: gix::date::Time {
            seconds: now,
            offset: 0,
        },
    };
    let mut time_buf = gix::date::parse::TimeBuf::default();
    let signature_ref = signature.to_ref(&mut time_buf);
    let merge_commit = repo
        .new_commit_as(
            signature_ref,
            signature_ref,
            message,
            tree_id.detach(),
            [target_id, source_id],
        )
        .map_err(|error| MergeError::Git(error.to_string()))?;
    let merge_id = merge_commit.id;

    let ref_name = format!("refs/heads/{target_branch}");
    repo.reference(
        ref_name.as_str(),
        merge_id,
        gix::refs::transaction::PreviousValue::MustExistAndMatch(target_id.into()),
        format!("merge pull request: {source_label} into {target_branch}"),
    )
    .map_err(|error| MergeError::Git(error.to_string()))?;

    Ok(merge_id.to_string())
}

/// Сливает `source_branch` в `target_branch`, создавая merge-коммит.
///
/// При конфликтах не изменяет целевую ветку и возвращает
/// [`MergeError::Conflict`]. Возвращает SHA созданного merge-коммита.
pub fn merge_branches(
    repo_path: &Path,
    source_branch: &str,
    target_branch: &str,
    actor: &str,
    message: &str,
    now: i64,
) -> Result<String, MergeError> {
    let repo = gix::open(repo_path).map_err(|error| MergeError::Git(error.to_string()))?;
    let source_id =
        branch_commit_id(&repo, source_branch).map_err(|_| MergeError::SourceBranchNotFound)?;
    merge_commit_ids(
        &repo,
        source_id,
        source_branch,
        target_branch,
        actor,
        message,
        now,
    )
}

/// Сливает коммит из другого репозитория форк-сети (объекты уже перенесены
/// в `repo_path`) в локальную целевую ветку.
#[allow(clippy::too_many_arguments)]
pub fn merge_commit_into_branch(
    repo_path: &Path,
    source_commit: &str,
    source_label: &str,
    target_branch: &str,
    actor: &str,
    message: &str,
    now: i64,
) -> Result<String, MergeError> {
    let repo = gix::open(repo_path).map_err(|error| MergeError::Git(error.to_string()))?;
    let source_id = source_commit
        .parse::<gix::ObjectId>()
        .map_err(|_| MergeError::SourceBranchNotFound)?;
    if repo
        .try_find_object(source_id)
        .map_err(|error| MergeError::Git(error.to_string()))?
        .is_none()
    {
        return Err(MergeError::SourceBranchNotFound);
    }
    merge_commit_ids(
        &repo,
        source_id,
        source_label,
        target_branch,
        actor,
        message,
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_commit(
        repo: &gix::Repository,
        message: &str,
        seconds: i64,
        parents: &[gix::ObjectId],
        files: &[(&str, &[u8])],
    ) -> gix::ObjectId {
        let mut entries: Vec<gix::objs::tree::Entry> = files
            .iter()
            .map(|(name, content)| {
                let blob = repo.write_blob(content).unwrap().detach();
                gix::objs::tree::Entry {
                    mode: gix::objs::tree::EntryKind::Blob.into(),
                    filename: (*name).into(),
                    oid: blob,
                }
            })
            .collect();
        entries.sort();
        let tree = repo
            .write_object(&gix::objs::Tree { entries })
            .unwrap()
            .detach();
        let signature = gix::actor::Signature {
            name: "Tester".into(),
            email: "tester@example.com".into(),
            time: gix::date::Time { seconds, offset: 0 },
        };
        repo.write_object(&gix::objs::Commit {
            tree,
            parents: parents.to_vec().into(),
            author: signature.clone(),
            committer: signature,
            encoding: None,
            message: format!("{message}\n").into(),
            extra_headers: Vec::new(),
        })
        .unwrap()
        .detach()
    }

    fn set_branch(repo: &gix::Repository, name: &str, id: gix::ObjectId) {
        repo.reference(
            format!("refs/heads/{name}"),
            id,
            gix::refs::transaction::PreviousValue::Any,
            "",
        )
        .unwrap();
    }

    fn branch_id(repo: &gix::Repository, name: &str) -> gix::ObjectId {
        let full_name = format!("refs/heads/{name}");
        repo.find_reference(full_name.as_str())
            .unwrap()
            .id()
            .detach()
    }

    #[test]
    fn merges_clean_branches_and_updates_target() {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let base = write_commit(&repo, "base", 100, &[], &[("a.txt", b"one\n")]);
        let target = write_commit(
            &repo,
            "target",
            200,
            &[base],
            &[("a.txt", b"one\n"), ("target.txt", b"t\n")],
        );
        let source = write_commit(
            &repo,
            "source",
            300,
            &[base],
            &[("a.txt", b"one\n"), ("source.txt", b"s\n")],
        );
        set_branch(&repo, "main", target);
        set_branch(&repo, "feature", source);

        let merged = merge_branches(dir.path(), "feature", "main", "alice", "Merge #1", 400)
            .expect("merge succeeds");
        assert_eq!(branch_id(&repo, "main").to_string(), merged);
        let commit = repo.find_commit(branch_id(&repo, "main")).unwrap();
        let parents: Vec<_> = commit.parent_ids().map(gix::Id::detach).collect();
        assert_eq!(parents, vec![target, source]);
    }

    #[test]
    fn refuses_conflicting_merge_without_moving_target() {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let base = write_commit(&repo, "base", 100, &[], &[("a.txt", b"one\n")]);
        let target = write_commit(&repo, "target", 200, &[base], &[("a.txt", b"target\n")]);
        let source = write_commit(&repo, "source", 300, &[base], &[("a.txt", b"source\n")]);
        set_branch(&repo, "main", target);
        set_branch(&repo, "feature", source);

        let result = merge_branches(dir.path(), "feature", "main", "alice", "Merge", 400);
        assert!(matches!(result, Err(MergeError::Conflict)));
        assert_eq!(branch_id(&repo, "main"), target);
    }

    #[test]
    fn merges_commit_from_another_fork_repository() {
        let base = tempfile::tempdir().unwrap();
        let source_path = base.path().join("alice/source");
        let target_path = base.path().join("bob/target");
        let source_repo = gix::init_bare(&source_path).unwrap();
        let root = write_commit(&source_repo, "root", 100, &[], &[("a.txt", b"root\n")]);
        set_branch(&source_repo, "main", root);
        crate::git::fork::fork_repository(base.path(), "alice", "source", "bob", "target").unwrap();

        // Новый коммит появляется в форке уже после создания target.
        let source_commit = write_commit(
            &source_repo,
            "feature",
            200,
            &[root],
            &[("a.txt", b"root\n"), ("feature.txt", b"f\n")],
        );
        set_branch(&source_repo, "feature", source_commit);

        let target_repo = gix::open(&target_path).unwrap();
        let target_commit = write_commit(
            &target_repo,
            "target",
            300,
            &[root],
            &[("a.txt", b"root\n"), ("target.txt", b"t\n")],
        );
        set_branch(&target_repo, "main", target_commit);
        drop(target_repo);

        assert!(
            crate::git::fork::ensure_object_present(&source_path, &target_path, source_commit)
                .unwrap()
        );
        let merged = merge_commit_into_branch(
            &target_path,
            &source_commit.to_string(),
            "alice/source:feature",
            "main",
            "bob",
            "Merge fork",
            400,
        )
        .unwrap();
        let target_repo = gix::open(&target_path).unwrap();
        assert_eq!(branch_id(&target_repo, "main").to_string(), merged);
        let commit = target_repo
            .find_commit(branch_id(&target_repo, "main"))
            .unwrap();
        let parents: Vec<_> = commit.parent_ids().map(gix::Id::detach).collect();
        assert_eq!(parents, vec![target_commit, source_commit]);
    }

    #[test]
    fn refuses_conflicting_merge_from_another_fork_repository() {
        let base = tempfile::tempdir().unwrap();
        let source_path = base.path().join("alice/source");
        let target_path = base.path().join("bob/target");
        let source_repo = gix::init_bare(&source_path).unwrap();
        let root = write_commit(&source_repo, "root", 100, &[], &[("a.txt", b"base\n")]);
        set_branch(&source_repo, "main", root);
        crate::git::fork::fork_repository(base.path(), "alice", "source", "bob", "target").unwrap();

        let source_commit = write_commit(
            &source_repo,
            "feature",
            200,
            &[root],
            &[("a.txt", b"source\n")],
        );
        set_branch(&source_repo, "feature", source_commit);

        let target_repo = gix::open(&target_path).unwrap();
        let target_commit = write_commit(
            &target_repo,
            "target",
            300,
            &[root],
            &[("a.txt", b"target\n")],
        );
        set_branch(&target_repo, "main", target_commit);
        drop(target_repo);

        assert!(
            crate::git::fork::ensure_object_present(&source_path, &target_path, source_commit)
                .unwrap()
        );
        let result = merge_commit_into_branch(
            &target_path,
            &source_commit.to_string(),
            "alice/source:feature",
            "main",
            "bob",
            "Merge fork",
            400,
        );
        assert!(matches!(result, Err(MergeError::Conflict)));
        let target_repo = gix::open(&target_path).unwrap();
        assert_eq!(branch_id(&target_repo, "main"), target_commit);
    }

    #[test]
    fn cross_repository_merge_requires_source_object_in_target() {
        let base = tempfile::tempdir().unwrap();
        let source_path = base.path().join("alice/source");
        let target_path = base.path().join("bob/target");
        let source_repo = gix::init_bare(&source_path).unwrap();
        let root = write_commit(&source_repo, "root", 100, &[], &[("a.txt", b"root\n")]);
        set_branch(&source_repo, "main", root);
        crate::git::fork::fork_repository(base.path(), "alice", "source", "bob", "target").unwrap();
        let missing = write_commit(
            &source_repo,
            "feature",
            200,
            &[root],
            &[("a.txt", b"source\n")],
        );
        set_branch(&source_repo, "feature", missing);

        let result = merge_commit_into_branch(
            &target_path,
            &missing.to_string(),
            "alice/source:feature",
            "main",
            "bob",
            "Merge fork",
            400,
        );
        assert!(matches!(result, Err(MergeError::SourceBranchNotFound)));
    }

    #[test]
    fn reports_missing_branches_and_unrelated_histories() {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let main = write_commit(&repo, "main", 100, &[], &[("a.txt", b"one\n")]);
        let other = write_commit(&repo, "other", 200, &[], &[("b.txt", b"two\n")]);
        set_branch(&repo, "main", main);
        set_branch(&repo, "other", other);

        assert!(matches!(
            merge_branches(dir.path(), "missing", "main", "alice", "m", 1),
            Err(MergeError::SourceBranchNotFound)
        ));
        assert!(matches!(
            merge_branches(dir.path(), "other", "missing", "alice", "m", 1),
            Err(MergeError::TargetBranchNotFound)
        ));
        assert!(matches!(
            merge_branches(dir.path(), "other", "main", "alice", "m", 1),
            Err(MergeError::NoMergeBase)
        ));
    }
}
