//! Нативный diff коммитов и произвольных пар коммитов через `gix`.
//!
//! Системный `git` не используется: деревья сравниваются через
//! `gix::object::tree::diff`, а текст — встроенным `imara-diff` из `gix`.

use super::repos::{CommitSummary, TreeError, commit_summary, git_error};
use gix::{
    diff::blob::{
        Algorithm, InternedInput, UnifiedDiff,
        unified_diff::{ConsumeHunk, ContextSize, DiffLineKind, HunkHeader},
    },
    object::tree::diff::ChangeDetached,
    objs::tree::EntryMode,
};
use std::{io, ops::ControlFlow, path::Path};

/// Максимум файлов, для которых строится diff на одной странице.
const MAX_DIFF_FILES: usize = 200;
/// Максимальный размер текстового файла, для которого строится построчный diff.
const MAX_DIFF_FILE_BYTES: u64 = 512 * 1024;
/// Максимум строк diff на один файл.
const MAX_DIFF_LINES_PER_FILE: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChangeKind {
    Added,
    Deleted,
    Modified,
}

impl FileChangeKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Added => "добавлен",
            Self::Deleted => "удалён",
            Self::Modified => "изменён",
        }
    }

    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Context,
    Added,
    Removed,
}

impl LineKind {
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Added => "add",
            Self::Removed => "remove",
        }
    }

    #[must_use]
    pub const fn sign(self) -> &'static str {
        match self {
            Self::Context => " ",
            Self::Added => "+",
            Self::Removed => "-",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiffLine {
    pub kind: LineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct DiffHunk {
    pub header: String,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone)]
pub struct FileDiff {
    pub path: String,
    pub old_path: Option<String>,
    pub kind: FileChangeKind,
    pub additions: u32,
    pub deletions: u32,
    /// Строковый diff применим (даже если изменений только в правах).
    pub has_stats: bool,
    pub hunks: Vec<DiffHunk>,
    pub notice: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiffChanges {
    pub files: Vec<FileDiff>,
    pub total_files: usize,
    pub additions: u32,
    pub deletions: u32,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct CommitDiff {
    pub commit: CommitSummary,
    pub changes: DiffChanges,
    pub note: Option<String>,
}

#[derive(Debug)]
pub struct CompareDiff {
    pub base: CommitSummary,
    pub head: CommitSummary,
    pub changes: DiffChanges,
}

#[derive(Default)]
struct RawLine {
    kind: Option<DiffLineKind>,
    text: String,
}

#[derive(Default)]
struct RawHunk {
    header: Option<HunkHeader>,
    lines: Vec<RawLine>,
}

/// Сборщик unified-diff хунков из `gix::diff::blob::UnifiedDiff`.
#[derive(Default)]
struct DiffCollector {
    hunks: Vec<RawHunk>,
    line_count: usize,
    truncated: bool,
}

impl ConsumeHunk for DiffCollector {
    type Out = (Vec<RawHunk>, bool);

    fn consume_hunk(
        &mut self,
        header: HunkHeader,
        lines: &[(DiffLineKind, &[u8])],
    ) -> io::Result<()> {
        let mut collected = Vec::new();
        for &(kind, content) in lines {
            if self.line_count >= MAX_DIFF_LINES_PER_FILE {
                self.truncated = true;
                break;
            }
            self.line_count += 1;
            collected.push(RawLine {
                kind: Some(kind),
                text: display_line(content),
            });
        }
        if !collected.is_empty() {
            self.hunks.push(RawHunk {
                header: Some(header),
                lines: collected,
            });
        }
        Ok(())
    }

    fn finish(self) -> (Vec<RawHunk>, bool) {
        (self.hunks, self.truncated)
    }
}

fn display_line(content: &[u8]) -> String {
    let text = String::from_utf8_lossy(content);
    let text = text.strip_suffix('\n').unwrap_or(&text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    text.to_string()
}

fn format_hunk_header(header: HunkHeader) -> String {
    let old_start = if header.before_hunk_len == 0 {
        header.before_hunk_start.saturating_sub(1)
    } else {
        header.before_hunk_start
    };
    let new_start = if header.after_hunk_len == 0 {
        header.after_hunk_start.saturating_sub(1)
    } else {
        header.after_hunk_start
    };
    format!(
        "@@ -{old_start},{} +{new_start},{} @@",
        header.before_hunk_len, header.after_hunk_len
    )
}

/// Результат построчного unified-diff двух текстов.
pub struct TextDiff {
    /// Хунки unified-diff.
    pub hunks: Vec<DiffHunk>,
    pub additions: u32,
    pub deletions: u32,
    /// Строки diff были усечены по `MAX_DIFF_LINES_PER_FILE`.
    pub truncated: bool,
}

/// Строит нативный построчный unified-diff двух текстов через `gix`/`imara-diff`.
#[must_use]
pub fn text_diff(old: &[u8], new: &[u8]) -> TextDiff {
    let input = InternedInput::new(old, new);
    let diff = gix::diff::blob::diff_with_slider_heuristics(Algorithm::Histogram, &input);
    let additions = diff.count_additions();
    let deletions = diff.count_removals();
    let collector = DiffCollector::default();
    let consumed =
        UnifiedDiff::new(&diff, &input, collector, ContextSize::symmetrical(3)).consume();
    let Ok((raw_hunks, truncated)) = consumed else {
        return TextDiff {
            hunks: Vec::new(),
            additions,
            deletions,
            truncated: true,
        };
    };

    let hunks = raw_hunks
        .into_iter()
        .filter_map(|raw| {
            let header = raw.header?;
            let mut old_line = header.before_hunk_start;
            let mut new_line = header.after_hunk_start;
            let mut lines = Vec::with_capacity(raw.lines.len());
            for line in raw.lines {
                let kind = match line.kind? {
                    DiffLineKind::Context => LineKind::Context,
                    DiffLineKind::Add => LineKind::Added,
                    DiffLineKind::Remove => LineKind::Removed,
                };
                let (old_lineno, new_lineno) = match kind {
                    LineKind::Context => {
                        let numbers = (Some(old_line), Some(new_line));
                        old_line += 1;
                        new_line += 1;
                        numbers
                    }
                    LineKind::Added => {
                        let numbers = (None, Some(new_line));
                        new_line += 1;
                        numbers
                    }
                    LineKind::Removed => {
                        let numbers = (Some(old_line), None);
                        old_line += 1;
                        numbers
                    }
                };
                lines.push(DiffLine {
                    kind,
                    old_line: old_lineno,
                    new_line: new_lineno,
                    text: line.text,
                });
            }
            Some(DiffHunk {
                header: format_hunk_header(header),
                lines,
            })
        })
        .collect();
    TextDiff {
        hunks,
        additions,
        deletions,
        truncated,
    }
}

/// Строит построчный diff текстов (например, комментариев), добавляя завершающий
/// перевод строки к последней строке, чтобы отсутствие `\n` в конце не создавало
/// ложную разницу.
#[must_use]
pub fn text_diff_lines(old: &str, new: &str) -> TextDiff {
    fn normalized(text: &str) -> Vec<u8> {
        let mut bytes = text.as_bytes().to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes
    }
    text_diff(&normalized(old), &normalized(new))
}

fn is_binary(data: &[u8]) -> bool {
    data.iter().take(8192).any(|&byte| byte == 0)
}

enum BlobForDiff {
    Missing,
    Text(Vec<u8>),
    Binary,
    TooLarge(u64),
}

fn load_blob_for_diff(
    repo: &gix::Repository,
    id: Option<gix::ObjectId>,
) -> Result<BlobForDiff, TreeError> {
    let Some(id) = id else {
        return Ok(BlobForDiff::Missing);
    };
    let size = repo.find_header(id).map_err(git_error)?.size();
    if size > MAX_DIFF_FILE_BYTES {
        return Ok(BlobForDiff::TooLarge(size));
    }
    let blob = repo.find_blob(id).map_err(git_error)?;
    if is_binary(&blob.data) {
        return Ok(BlobForDiff::Binary);
    }
    Ok(BlobForDiff::Text(blob.data.clone()))
}

struct ChangeEntry {
    path: String,
    old_path: Option<String>,
    kind: FileChangeKind,
    old_id: Option<gix::ObjectId>,
    new_id: Option<gix::ObjectId>,
    old_mode: Option<EntryMode>,
    new_mode: Option<EntryMode>,
}

fn change_entry(change: &ChangeDetached) -> Option<ChangeEntry> {
    match change {
        ChangeDetached::Addition {
            location,
            entry_mode,
            id,
            ..
        } => {
            if entry_mode.is_tree() {
                return None;
            }
            Some(ChangeEntry {
                path: location.to_string(),
                old_path: None,
                kind: FileChangeKind::Added,
                old_id: None,
                new_id: Some(*id),
                old_mode: None,
                new_mode: Some(*entry_mode),
            })
        }
        ChangeDetached::Deletion {
            location,
            entry_mode,
            id,
            ..
        } => {
            if entry_mode.is_tree() {
                return None;
            }
            Some(ChangeEntry {
                path: location.to_string(),
                old_path: None,
                kind: FileChangeKind::Deleted,
                old_id: Some(*id),
                new_id: None,
                old_mode: Some(*entry_mode),
                new_mode: None,
            })
        }
        ChangeDetached::Modification {
            location,
            previous_entry_mode,
            previous_id,
            entry_mode,
            id,
        } => {
            if previous_entry_mode.is_tree() || entry_mode.is_tree() {
                return None;
            }
            Some(ChangeEntry {
                path: location.to_string(),
                old_path: None,
                kind: FileChangeKind::Modified,
                old_id: Some(*previous_id),
                new_id: Some(*id),
                old_mode: Some(*previous_entry_mode),
                new_mode: Some(*entry_mode),
            })
        }
        ChangeDetached::Rewrite {
            source_location,
            source_entry_mode,
            source_id,
            entry_mode,
            id,
            location,
            ..
        } => {
            if source_entry_mode.is_tree() || entry_mode.is_tree() {
                return None;
            }
            let old_path = (source_location != location).then(|| source_location.to_string());
            Some(ChangeEntry {
                path: location.to_string(),
                old_path,
                kind: FileChangeKind::Modified,
                old_id: Some(*source_id),
                new_id: Some(*id),
                old_mode: Some(*source_entry_mode),
                new_mode: Some(*entry_mode),
            })
        }
    }
}

fn mode_changed(old_mode: Option<EntryMode>, new_mode: Option<EntryMode>) -> bool {
    old_mode
        .zip(new_mode)
        .is_some_and(|(old, new)| old.value() != new.value())
}

fn build_file_diff(repo: &gix::Repository, entry: ChangeEntry) -> Result<FileDiff, TreeError> {
    let old_is_submodule = entry.old_mode.is_some_and(|mode| mode.is_commit());
    let new_is_submodule = entry.new_mode.is_some_and(|mode| mode.is_commit());
    if old_is_submodule || new_is_submodule {
        return Ok(FileDiff {
            path: entry.path,
            old_path: entry.old_path,
            kind: entry.kind,
            additions: 0,
            deletions: 0,
            has_stats: false,
            hunks: Vec::new(),
            notice: Some("Сабмодуль: изменена ссылка на коммит.".to_string()),
        });
    }

    let old_content = load_blob_for_diff(repo, entry.old_id)?;
    let new_content = load_blob_for_diff(repo, entry.new_id)?;

    let too_large = match (&old_content, &new_content) {
        (BlobForDiff::TooLarge(size), _) | (_, BlobForDiff::TooLarge(size)) => Some(*size),
        _ => None,
    };
    if let Some(size) = too_large {
        return Ok(FileDiff {
            path: entry.path,
            old_path: entry.old_path,
            kind: entry.kind,
            additions: 0,
            deletions: 0,
            has_stats: false,
            hunks: Vec::new(),
            notice: Some(format!(
                "Файл слишком большой для построчного diff ({}).",
                super::repos::format_size(size)
            )),
        });
    }

    if matches!(old_content, BlobForDiff::Binary) || matches!(new_content, BlobForDiff::Binary) {
        return Ok(FileDiff {
            path: entry.path,
            old_path: entry.old_path,
            kind: entry.kind,
            additions: 0,
            deletions: 0,
            has_stats: false,
            hunks: Vec::new(),
            notice: Some("Бинарный файл: построчный diff не отображается.".to_string()),
        });
    }

    let old_bytes = match old_content {
        BlobForDiff::Text(data) => data,
        BlobForDiff::Missing | BlobForDiff::Binary | BlobForDiff::TooLarge(_) => Vec::new(),
    };
    let new_bytes = match new_content {
        BlobForDiff::Text(data) => data,
        BlobForDiff::Missing | BlobForDiff::Binary | BlobForDiff::TooLarge(_) => Vec::new(),
    };

    let text_diff = text_diff(&old_bytes, &new_bytes);
    let TextDiff {
        hunks,
        additions,
        deletions,
        truncated: line_truncated,
    } = text_diff;

    let mut notes = Vec::new();
    if mode_changed(entry.old_mode, entry.new_mode) {
        let old_mode = entry
            .old_mode
            .map_or_else(String::new, |mode| format!("{:o}", mode.value()));
        let new_mode = entry
            .new_mode
            .map_or_else(String::new, |mode| format!("{:o}", mode.value()));
        notes.push(format!("Права доступа изменены: {old_mode} → {new_mode}."));
    }
    if line_truncated {
        notes.push(format!(
            "Показаны первые {MAX_DIFF_LINES_PER_FILE} строк diff."
        ));
    }
    let notice = (!notes.is_empty()).then(|| notes.join(" "));

    Ok(FileDiff {
        path: entry.path,
        old_path: entry.old_path,
        kind: entry.kind,
        additions,
        deletions,
        has_stats: additions > 0 || deletions > 0,
        hunks,
        notice,
    })
}

fn diff_trees(
    repo: &gix::Repository,
    old_tree: &gix::Tree<'_>,
    new_tree: &gix::Tree<'_>,
) -> Result<DiffChanges, TreeError> {
    let mut detached = Vec::new();
    let mut platform = old_tree.changes().map_err(git_error)?;
    platform.options(|options| {
        options.track_rewrites(None);
    });
    platform
        .for_each_to_obtain_tree(new_tree, |change| {
            detached.push(change.detach());
            Ok(ControlFlow::Continue(()))
        })
        .map_err(git_error)?;

    let mut entries: Vec<ChangeEntry> = detached.iter().filter_map(change_entry).collect();
    entries.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.kind.class().cmp(b.kind.class()))
    });
    let total_files = entries.len();
    let truncated = total_files > MAX_DIFF_FILES;
    entries.truncate(MAX_DIFF_FILES);

    let mut files = Vec::with_capacity(entries.len());
    let mut additions = 0_u32;
    let mut deletions = 0_u32;
    for entry in entries {
        let file = build_file_diff(repo, entry)?;
        additions = additions.saturating_add(file.additions);
        deletions = deletions.saturating_add(file.deletions);
        files.push(file);
    }

    Ok(DiffChanges {
        files,
        total_files,
        additions,
        deletions,
        truncated,
    })
}

fn resolve_commit<'repo>(
    repo: &'repo gix::Repository,
    rev: &str,
) -> Result<gix::Commit<'repo>, TreeError> {
    let id = repo
        .rev_parse_single(rev)
        .map_err(|_| TreeError::CommitNotFound)?;
    repo.find_commit(id.detach())
        .map_err(|_| TreeError::CommitNotFound)
}

/// Diff коммита относительно первого родителя (или пустого дерева для корневого).
pub fn commit_diff(path: &Path, rev: &str) -> Result<CommitDiff, TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let commit = resolve_commit(&repo, rev)?;
    let summary = commit_summary(&commit)?;
    let parent_ids: Vec<_> = commit.parent_ids().map(gix::Id::detach).collect();
    let (old_tree, note) = if let Some(parent_id) = parent_ids.first() {
        let parent = repo.find_commit(*parent_id).map_err(git_error)?;
        let note = (parent_ids.len() > 1).then(|| {
            "Для merge-коммита показаны изменения относительно первого родителя.".to_string()
        });
        (parent.tree().map_err(git_error)?, note)
    } else {
        (repo.empty_tree(), None)
    };
    let new_tree = commit.tree().map_err(git_error)?;
    let changes = diff_trees(&repo, &old_tree, &new_tree)?;
    Ok(CommitDiff {
        commit: summary,
        changes,
        note,
    })
}

/// Diff между двумя коммитами: изменения деревьев от `from` к `to`.
pub fn compare_diff(path: &Path, from_rev: &str, to_rev: &str) -> Result<CompareDiff, TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let base_commit = resolve_commit(&repo, from_rev)?;
    let head_commit = resolve_commit(&repo, to_rev)?;
    let base = commit_summary(&base_commit)?;
    let head = commit_summary(&head_commit)?;
    let old_tree = base_commit.tree().map_err(git_error)?;
    let new_tree = head_commit.tree().map_err(git_error)?;
    let changes = diff_trees(&repo, &old_tree, &new_tree)?;
    Ok(CompareDiff {
        base,
        head,
        changes,
    })
}

/// Diff pull request: изменения исходной ветки относительно merge-base
/// с целевой веткой.
#[derive(Debug)]
pub struct BranchDiff {
    pub source: CommitSummary,
    pub target: CommitSummary,
    pub merge_base: Option<CommitSummary>,
    pub changes: DiffChanges,
}

fn resolve_branch_commit<'repo>(
    repo: &'repo gix::Repository,
    branch: &str,
) -> Result<gix::Commit<'repo>, TreeError> {
    let full_name = format!("refs/heads/{branch}");
    let reference = repo
        .find_reference(full_name.as_str())
        .map_err(|_| TreeError::BranchNotFound)?;
    let id = reference
        .try_id()
        .ok_or(TreeError::BranchNotFound)?
        .detach();
    repo.find_commit(id).map_err(|_| TreeError::BranchNotFound)
}

fn branch_diff_commits<'repo>(
    repo: &'repo gix::Repository,
    source_commit: &gix::Commit<'repo>,
    target_commit: &gix::Commit<'repo>,
) -> Result<BranchDiff, TreeError> {
    let source = commit_summary(source_commit)?;
    let target = commit_summary(target_commit)?;

    let merge_base_id = repo
        .merge_base(source_commit.id, target_commit.id)
        .map_err(git_error)?
        .map(gix::Id::detach);
    let (base_commit, old_tree) = if let Some(base_id) = merge_base_id {
        let commit = repo.find_commit(base_id).map_err(git_error)?;
        let tree = commit.tree().map_err(git_error)?;
        (Some(commit), tree)
    } else {
        (None, repo.empty_tree())
    };
    let merge_base = base_commit.as_ref().map(commit_summary).transpose()?;
    let new_tree = source_commit.tree().map_err(git_error)?;
    let changes = diff_trees(repo, &old_tree, &new_tree)?;
    Ok(BranchDiff {
        source,
        target,
        merge_base,
        changes,
    })
}

/// Сравнивает исходную ветку PR с её merge-base относительно целевой ветки.
pub fn branch_diff(
    path: &Path,
    source_branch: &str,
    target_branch: &str,
) -> Result<BranchDiff, TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let source_commit = resolve_branch_commit(&repo, source_branch)?;
    let target_commit = resolve_branch_commit(&repo, target_branch)?;
    branch_diff_commits(&repo, &source_commit, &target_commit)
}

/// Сравнивает ветку исходного репозитория (например, форка) с веткой целевого.
///
/// Недостающие объекты источника переносятся в целевой репозиторий, после чего
/// diff строится нативно в одном `gix`-репозитории.
pub fn branch_diff_from_repo(
    target_path: &Path,
    source_path: &Path,
    source_branch: &str,
    target_branch: &str,
) -> Result<BranchDiff, TreeError> {
    if target_path == source_path {
        return branch_diff(target_path, source_branch, target_branch);
    }
    let source_repo = gix::open(source_path).map_err(git_error)?;
    let source_commit_source = resolve_branch_commit(&source_repo, source_branch)?;
    let source_id = source_commit_source.id;
    crate::git::fork::ensure_object_present(source_path, target_path, source_id)
        .map_err(|error| TreeError::Other(error.to_string()))?;
    let repo = gix::open(target_path).map_err(git_error)?;
    let source_commit = repo
        .find_commit(source_id)
        .map_err(|_| TreeError::BranchNotFound)?;
    let target_commit = resolve_branch_commit(&repo, target_branch)?;
    branch_diff_commits(&repo, &source_commit, &target_commit)
}

/// Упорядочивает пару коммитов для сравнения: предок идёт первым,
/// иначе более старый по времени.
pub fn order_commits(path: &Path, a: &str, b: &str) -> Result<(String, String), TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let first = resolve_commit(&repo, a)?;
    let second = resolve_commit(&repo, b)?;
    let first_id = first.id;
    let second_id = second.id;
    if first_id == second_id {
        return Ok((first_id.to_string(), second_id.to_string()));
    }

    let merge_base = repo
        .merge_base(first_id, second_id)
        .map_err(git_error)?
        .map(gix::Id::detach);
    if merge_base == Some(first_id) {
        return Ok((first_id.to_string(), second_id.to_string()));
    }
    if merge_base == Some(second_id) {
        return Ok((second_id.to_string(), first_id.to_string()));
    }

    let first_time = first.time().map_or(0, |time| time.seconds);
    let second_time = second.time().map_or(0, |time| time.seconds);
    if first_time <= second_time {
        Ok((first_id.to_string(), second_id.to_string()))
    } else {
        Ok((second_id.to_string(), first_id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gix::objs::tree::EntryKind;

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
                    mode: EntryKind::Blob.into(),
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

    fn test_repo() -> (tempfile::TempDir, gix::ObjectId) {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let first = write_commit(
            &repo,
            "first",
            100,
            &[],
            &[("a.txt", b"one\ntwo\nthree\n"), ("b.txt", b"keep\n")],
        );
        (dir, first)
    }

    #[test]
    fn root_commit_diff_shows_added_files_and_lines() {
        let (dir, first) = test_repo();
        let diff = commit_diff(dir.path(), &first.to_string()).unwrap();
        assert_eq!(diff.commit.summary, "first");
        assert_eq!(diff.changes.total_files, 2);
        assert_eq!(diff.changes.additions, 4);
        assert_eq!(diff.changes.deletions, 0);
        assert!(diff.note.is_none());

        let a = diff
            .changes
            .files
            .iter()
            .find(|f| f.path == "a.txt")
            .unwrap();
        assert_eq!(a.kind, FileChangeKind::Added);
        assert_eq!(a.additions, 3);
        assert_eq!(a.hunks.len(), 1);
        assert_eq!(a.hunks[0].header, "@@ -0,0 +1,3 @@");
        let lines = &a.hunks[0].lines;
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].kind, LineKind::Added);
        assert_eq!(lines[0].old_line, None);
        assert_eq!(lines[0].new_line, Some(1));
        assert_eq!(lines[0].text, "one");
    }

    #[test]
    fn modification_diff_shows_context_and_line_numbers() {
        let (dir, first) = test_repo();
        let repo = gix::open(dir.path()).unwrap();
        let second = write_commit(
            &repo,
            "second",
            200,
            &[first],
            &[("a.txt", b"one\nTWO\nthree\n"), ("b.txt", b"keep\n")],
        );
        let diff = compare_diff(dir.path(), &first.to_string(), &second.to_string()).unwrap();
        assert_eq!(diff.base.id, first.to_string());
        assert_eq!(diff.head.id, second.to_string());
        assert_eq!(diff.changes.total_files, 1);
        assert_eq!(diff.changes.additions, 1);
        assert_eq!(diff.changes.deletions, 1);

        let a = &diff.changes.files[0];
        assert_eq!(a.kind, FileChangeKind::Modified);
        assert_eq!(a.hunks[0].header, "@@ -1,3 +1,3 @@");
        let lines = &a.hunks[0].lines;
        assert_eq!(lines.len(), 4);
        assert_eq!(
            (lines[0].kind, lines[0].old_line, lines[0].new_line),
            (LineKind::Context, Some(1), Some(1))
        );
        assert_eq!(
            (lines[1].kind, lines[1].old_line, lines[1].new_line),
            (LineKind::Removed, Some(2), None)
        );
        assert_eq!(
            (lines[2].kind, lines[2].old_line, lines[2].new_line),
            (LineKind::Added, None, Some(2))
        );
        assert_eq!(
            (lines[3].kind, lines[3].old_line, lines[3].new_line),
            (LineKind::Context, Some(3), Some(3))
        );
    }

    #[test]
    fn deletion_addition_and_binary_are_described() {
        let (dir, first) = test_repo();
        let repo = gix::open(dir.path()).unwrap();
        let second = write_commit(
            &repo,
            "second",
            200,
            &[first],
            &[("a.txt", b"one\ntwo\nthree\n"), ("c.bin", b"\x00\x01\x02")],
        );
        let diff = compare_diff(dir.path(), &first.to_string(), &second.to_string()).unwrap();

        let b = diff
            .changes
            .files
            .iter()
            .find(|f| f.path == "b.txt")
            .unwrap();
        assert_eq!(b.kind, FileChangeKind::Deleted);
        assert_eq!(b.deletions, 1);
        assert_eq!(b.hunks[0].header, "@@ -1,1 +0,0 @@");

        let c = diff
            .changes
            .files
            .iter()
            .find(|f| f.path == "c.bin")
            .unwrap();
        assert_eq!(c.kind, FileChangeKind::Added);
        assert!(c.hunks.is_empty());
        assert!(c.notice.as_deref().unwrap().contains("Бинарный"));
    }

    #[test]
    fn merge_diff_uses_first_parent_and_notes_it() {
        let (dir, base) = test_repo();
        let repo = gix::open(dir.path()).unwrap();
        let left = write_commit(
            &repo,
            "left",
            200,
            &[base],
            &[("a.txt", b"left\n"), ("b.txt", b"keep\n")],
        );
        let right = write_commit(
            &repo,
            "right",
            300,
            &[base],
            &[("a.txt", b"one\ntwo\nthree\n"), ("b.txt", b"right\n")],
        );
        let merge = write_commit(
            &repo,
            "merge",
            400,
            &[left, right],
            &[("a.txt", b"left\n"), ("b.txt", b"right\n")],
        );
        let diff = commit_diff(dir.path(), &merge.to_string()).unwrap();
        assert!(diff.commit.is_merge);
        assert!(diff.note.as_deref().unwrap().contains("первого родителя"));
        assert_eq!(diff.changes.total_files, 1);
        assert_eq!(diff.changes.files[0].path, "b.txt");
    }

    #[test]
    fn orders_compare_commits_oldest_first() {
        let (dir, first) = test_repo();
        let repo = gix::open(dir.path()).unwrap();
        let second = write_commit(
            &repo,
            "second",
            200,
            &[first],
            &[("a.txt", b"one\nTWO\nthree\n"), ("b.txt", b"keep\n")],
        );
        let first_s = first.to_string();
        let second_s = second.to_string();
        let ordered = order_commits(dir.path(), &second_s, &first_s).unwrap();
        assert_eq!(ordered, (first_s, second_s));
        let same = order_commits(dir.path(), &first.to_string(), &first.to_string()).unwrap();
        assert_eq!(same, (first.to_string(), first.to_string()));
    }

    #[test]
    fn cross_repository_branch_diff_copies_source_objects() {
        let base = tempfile::tempdir().unwrap();
        let upstream_path = base.path().join("alice/upstream");
        let fork_path = base.path().join("bob/upstream");
        let upstream = gix::init_bare(&upstream_path).unwrap();
        let root = write_commit(&upstream, "root", 100, &[], &[("a.txt", b"root\n")]);
        let target = write_commit(
            &upstream,
            "target",
            200,
            &[root],
            &[("a.txt", b"root\n"), ("upstream.txt", b"u\n")],
        );
        upstream
            .reference(
                "refs/heads/main",
                target,
                gix::refs::transaction::PreviousValue::Any,
                "",
            )
            .unwrap();
        crate::git::fork::fork_repository(base.path(), "alice", "upstream", "bob", "upstream")
            .unwrap();
        let fork = gix::open(&fork_path).unwrap();
        let feature = write_commit(
            &fork,
            "feature",
            300,
            &[root],
            &[("a.txt", b"root\n"), ("fork.txt", b"f\n")],
        );
        fork.reference(
            "refs/heads/feature",
            feature,
            gix::refs::transaction::PreviousValue::Any,
            "",
        )
        .unwrap();
        drop(fork);

        let diff = branch_diff_from_repo(&upstream_path, &fork_path, "feature", "main").unwrap();
        assert_eq!(diff.merge_base.unwrap().id, root.to_string());
        assert_eq!(diff.source.id, feature.to_string());
        assert_eq!(diff.target.id, target.to_string());
        let changed: Vec<_> = diff
            .changes
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(changed, vec!["fork.txt"]);

        assert!(matches!(
            branch_diff_from_repo(&upstream_path, &fork_path, "missing", "main"),
            Err(TreeError::BranchNotFound)
        ));
        assert!(matches!(
            branch_diff_from_repo(
                &base.path().join("missing/repo"),
                &fork_path,
                "feature",
                "main"
            ),
            Err(TreeError::Other(_))
        ));
    }

    #[test]
    fn rejects_missing_commit_revs() {
        let (dir, first) = test_repo();
        let missing = "deadbeef".to_string();
        assert!(matches!(
            commit_diff(dir.path(), &missing),
            Err(TreeError::CommitNotFound)
        ));
        assert!(matches!(
            compare_diff(dir.path(), &first.to_string(), &missing),
            Err(TreeError::CommitNotFound)
        ));
        assert!(matches!(
            order_commits(dir.path(), &first.to_string(), &missing),
            Err(TreeError::CommitNotFound)
        ));
    }
}
