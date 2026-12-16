use crate::gpg::CommitSignature;
use gix::{bstr::ByteSlice, objs::tree::EntryKind};
use std::collections::{BTreeMap, HashMap};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::UNIX_EPOCH;

/// Доля языка среди файлов репозитория.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageShare {
    pub name: &'static str,
    /// Округлённый процент от общего числа распознанных файлов (1..=100).
    pub percent: u8,
}

/// Информация о найденном bare-репозитории для дашборда.
#[derive(Debug, Clone)]
pub struct RepoInfo {
    pub owner: String,
    pub repo: String,
    pub updated_ts: i64,
    pub languages: Vec<LanguageShare>,
}

type CachedLanguages = (String, Vec<LanguageShare>);

/// Кэш языков по пути репозитория и id его `HEAD`-дерева.
/// Сканирование дерева больших репозиториев (например, systemd) заметно дороже
/// обычного чтения метаданных, поэтому повторно дерево не обходим.
static LANGUAGE_CACHE: LazyLock<Mutex<HashMap<PathBuf, CachedLanguages>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Возвращает список репозиториев в `repos_base`.
/// Ожидается структура `repos_base/<owner>/<repo>` (bare git dir).
#[must_use]
pub fn scan_repos(base: &Path) -> Vec<RepoInfo> {
    let mut out = Vec::new();

    let Ok(owners) = std::fs::read_dir(base) else {
        return out;
    };

    for owner_entry in owners.flatten() {
        let owner_path: PathBuf = owner_entry.path();
        if !owner_path.is_dir() {
            continue;
        }
        let owner = owner_entry.file_name().to_string_lossy().to_string();

        let Ok(repos) = std::fs::read_dir(&owner_path) else {
            continue;
        };
        for repo_entry in repos.flatten() {
            let repo_path = repo_entry.path();
            if !repo_path.is_dir() {
                continue;
            }
            let repo = repo_entry.file_name().to_string_lossy().to_string();
            let fallback_ts = file_mtime_ts(&repo_path);
            let (updated_ts, languages) = inspect_repo(&repo_path, fallback_ts);
            out.push(RepoInfo {
                owner: owner.clone(),
                repo,
                updated_ts,
                languages,
            });
        }
    }

    out.sort_by(|a, b| (&a.owner, &a.repo).cmp(&(&b.owner, &b.repo)));
    out
}

fn file_mtime_ts(path: &Path) -> i64 {
    std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn inspect_repo(path: &Path, fallback_ts: i64) -> (i64, Vec<LanguageShare>) {
    let Ok(repo) = gix::open(path) else {
        return (fallback_ts, Vec::new());
    };
    let Some((_, commit)) = default_commit(&repo) else {
        return (fallback_ts, Vec::new());
    };

    let updated_ts = commit.time().ok().map_or(fallback_ts, |time| time.seconds);

    let Ok(tree) = commit.tree() else {
        return (updated_ts, Vec::new());
    };
    let tree_key = tree.id.to_string();

    if let Ok(cache) = LANGUAGE_CACHE.lock()
        && let Some((cached_key, languages)) = cache.get(path)
        && *cached_key == tree_key
    {
        return (updated_ts, languages.clone());
    }

    let languages = detect_languages(&tree);

    if let Ok(mut cache) = LANGUAGE_CACHE.lock() {
        cache.insert(path.to_path_buf(), (tree_key, languages.clone()));
    }

    (updated_ts, languages)
}

/// Ветка по умолчанию и её коммит; `None` для пустого репозитория.
fn default_commit(repo: &gix::Repository) -> Option<(String, gix::Commit<'_>)> {
    let branch = crate::git::default_branch::resolve(repo)?;
    let commit = repo.find_commit(branch.commit_id).ok()?;
    Some((branch.name, commit))
}

/// Минимальная доля файлов языка, при которой он показывается в дашборде.
///
/// Без порога один случайный файл (например, Go-обёртка в C++-проекте или
/// `Dockerfile`) добавлял бы «язык», которого в проекте фактически нет.
const MIN_LANGUAGE_SHARE_PERCENT: usize = 5;

#[derive(Default)]
struct LanguageCounter {
    counts: BTreeMap<&'static str, usize>,
    /// Заголовочные `.h`-файлы: в C++-проекте они относятся к C++.
    headers: usize,
}

impl gix::traverse::tree::Visit for LanguageCounter {
    fn pop_back_tracked_path_and_set_current(&mut self) {}

    fn pop_front_tracked_path_and_set_current(&mut self) {}

    fn push_back_tracked_path_component(&mut self, _component: &gix::bstr::BStr) {}

    fn push_path_component(&mut self, _component: &gix::bstr::BStr) {}

    fn pop_path_component(&mut self) {}

    fn visit_tree(
        &mut self,
        _entry: &gix::objs::tree::EntryRef<'_>,
    ) -> gix::traverse::tree::visit::Action {
        ControlFlow::Continue(true)
    }

    fn visit_nontree(
        &mut self,
        entry: &gix::objs::tree::EntryRef<'_>,
    ) -> gix::traverse::tree::visit::Action {
        add_language(
            &mut self.counts,
            &mut self.headers,
            &entry.filename.to_str_lossy(),
        );
        ControlFlow::Continue(true)
    }
}

fn detect_languages(tree: &gix::Tree<'_>) -> Vec<LanguageShare> {
    let mut counter = LanguageCounter::default();
    if tree.traverse().breadthfirst(&mut counter).is_err() {
        return Vec::new();
    }

    rank_languages(counter.counts, counter.headers)
}

/// Учитывает один файл: `.h`-заголовки откладываются отдельно, чтобы потом
/// отнести их к C++ (если он есть) или к C.
fn add_language(counts: &mut BTreeMap<&'static str, usize>, headers: &mut usize, name: &str) {
    let Some(language) = language_for_filename(name) else {
        return;
    };
    let is_header = language == "C"
        && name
            .rsplit('/')
            .next()
            .is_some_and(|file| file.to_ascii_lowercase().ends_with(".h"));
    if is_header {
        *headers += 1;
    } else {
        *counts.entry(language).or_insert(0) += 1;
    }
}

/// Оставляет только значимые языки: не меньше [`MIN_LANGUAGE_SHARE_PERCENT`]
/// процентов файлов, и считает их долю. Если таких нет, возвращает самый
/// частый язык. Сортировка — по убыванию доли.
fn rank_languages(mut counts: BTreeMap<&'static str, usize>, headers: usize) -> Vec<LanguageShare> {
    if headers > 0 {
        let target = if counts.contains_key("C++") {
            "C++"
        } else {
            "C"
        };
        *counts.entry(target).or_insert(0) += headers;
    }

    let total: usize = counts.values().sum();
    if total == 0 {
        return Vec::new();
    }

    let mut ranked: Vec<(&'static str, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let to_share = |(name, count): &(&'static str, usize)| LanguageShare {
        name,
        percent: u8::try_from((count * 100 + total / 2) / total).unwrap_or(100),
    };

    let mut languages: Vec<LanguageShare> = ranked
        .iter()
        .filter(|(_, count)| *count * 100 >= total * MIN_LANGUAGE_SHARE_PERCENT)
        .map(to_share)
        .collect();

    if languages.is_empty()
        && let Some(top) = ranked.first()
    {
        languages.push(to_share(top));
    }
    languages
}

/// Определяет язык по имени файла.
///
/// Чистая эвристика: сначала проверяются известные имена файлов-маркеров,
/// затем расширение. Содержимое файлов не анализируется.
#[must_use]
pub fn language_for_filename(name: &str) -> Option<&'static str> {
    let file_name = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();

    match file_name.as_str() {
        "makefile" | "gnumakefile" | "makefile.am" | "makefile.in" => return Some("Makefile"),
        "cmakelists.txt" => return Some("CMake"),
        "dockerfile" => return Some("Dockerfile"),
        "cargo.toml" => return Some("Rust"),
        "package.json" => return Some("JavaScript"),
        "tsconfig.json" => return Some("TypeScript"),
        "go.mod" => return Some("Go"),
        "pyproject.toml" | "setup.py" | "requirements.txt" => return Some("Python"),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => return Some("Java"),
        "gemfile" => return Some("Ruby"),
        "composer.json" => return Some("PHP"),
        "build.zig" => return Some("Zig"),
        "meson.build" => return Some("Meson"),
        "configure.ac" => return Some("Autoconf"),
        _ => {}
    }

    let extension = file_name.rsplit_once('.')?.1;
    match extension {
        "rs" => Some("Rust"),
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" | "h++" => Some("C++"),
        "py" | "pyw" | "pyi" => Some("Python"),
        "go" => Some("Go"),
        "js" | "mjs" | "cjs" | "jsx" => Some("JavaScript"),
        "ts" | "mts" | "cts" | "tsx" => Some("TypeScript"),
        "java" => Some("Java"),
        "kt" | "kts" => Some("Kotlin"),
        "rb" => Some("Ruby"),
        "php" => Some("PHP"),
        "cs" => Some("C#"),
        "swift" => Some("Swift"),
        "m" | "mm" => Some("Objective-C"),
        "scala" => Some("Scala"),
        "zig" => Some("Zig"),
        "sh" | "bash" | "zsh" | "fish" => Some("Shell"),
        "ps1" => Some("PowerShell"),
        "lua" => Some("Lua"),
        "pl" | "pm" => Some("Perl"),
        "r" => Some("R"),
        "dart" => Some("Dart"),
        "ex" | "exs" => Some("Elixir"),
        "erl" | "hrl" => Some("Erlang"),
        "hs" => Some("Haskell"),
        "ml" | "mli" => Some("OCaml"),
        "clj" | "cljs" | "cljc" => Some("Clojure"),
        "fs" | "fsx" | "fsi" => Some("F#"),
        "vb" => Some("Visual Basic"),
        "s" | "asm" => Some("Assembly"),
        "groovy" => Some("Groovy"),
        "sql" => Some("SQL"),
        "html" | "htm" => Some("HTML"),
        "css" => Some("CSS"),
        "scss" => Some("SCSS"),
        "sass" => Some("Sass"),
        "less" => Some("Less"),
        "sol" => Some("Solidity"),
        "nim" => Some("Nim"),
        "jl" => Some("Julia"),
        "cr" => Some("Crystal"),
        "d" => Some("D"),
        _ => None,
    }
}

/// Возвращает все встреченные языки, отсортированные по числу файлов
/// (при равенстве — по алфавиту). Удобно для тестов и фаззинга.
#[must_use]
pub fn detect_languages_from_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Vec<LanguageShare> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut headers = 0;
    for name in names {
        add_language(&mut counts, &mut headers, name);
    }
    rank_languages(counts, headers)
}

// -------------------- Просмотр дерева и файлов --------------------

/// Максимальный размер файла, который показываем в браузере.
const MAX_BLOB_PREVIEW_BYTES: u64 = 512 * 1024;

/// Ошибка чтения дерева/файла репозитория для GUI.
#[derive(Debug)]
pub enum TreeError {
    /// В репозитории нет коммитов (HEAD ещё не указывает на ветку).
    NoHead,
    /// Запрошенный коммит не найден или идентификатор некорректен.
    CommitNotFound,
    /// Выбранная ветка не найдена.
    BranchNotFound,
    /// Запрошенный путь не найден в дереве коммита.
    NotFound,
    /// Запрошенный путь указывает не на каталог.
    NotDirectory,
    /// Запрошенный путь указывает не на файл.
    NotFile,
    /// Любая другая ошибка gix.
    Other(String),
}

/// Элемент каталога в дереве коммита.
#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_submodule: bool,
    pub size: Option<u64>,
}

/// Краткая информация о коммите.
#[derive(Debug, Clone)]
pub struct HeadInfo {
    /// Полный SHA-1 коммита.
    pub full_id: String,
    pub short_id: String,
    pub summary: String,
}

/// Что именно открыть: ветку по умолчанию, выбранную ветку или коммит.
#[derive(Debug, Clone, Copy)]
pub enum BrowseRef<'a> {
    Default,
    Branch(&'a str),
    Commit(&'a str),
}

/// Содержимое текущего каталога и информация о выбранной ветке.
#[derive(Debug)]
pub struct TreeView {
    pub entries: Vec<TreeEntry>,
    pub head: Option<HeadInfo>,
    /// Реально существующая ветка, содержимое которой показано (если не коммит).
    pub branch: Option<String>,
    /// Все локальные ветки репозитория.
    pub branches: Vec<String>,
}

/// Как показывать содержимое файла.
#[derive(Debug)]
pub enum BlobContent {
    Text(String),
    Binary,
    TooLarge,
}

/// Просматриваемый файл.
#[derive(Debug)]
pub struct BlobView {
    pub size: u64,
    pub content: BlobContent,
    pub is_symlink: bool,
    pub head: Option<HeadInfo>,
    /// Реально существующая ветка, из которой прочитан файл.
    pub branch: Option<String>,
    /// Все локальные ветки репозитория.
    pub branches: Vec<String>,
}

/// Один коммит в списке истории.
#[derive(Debug, Clone)]
pub struct CommitSummary {
    pub id: String,
    pub short_id: String,
    pub summary: String,
    /// Полное сообщение коммита (без завершающих переводов строк).
    pub message: String,
    pub author: String,
    pub date_label: String,
    pub is_merge: bool,
    /// GPG-подпись коммита, если она присутствует в заголовках.
    pub signature: Option<CommitSignature>,
}

/// История коммитов выбранной ветки (постранично).
#[derive(Debug)]
pub struct HistoryView {
    pub commits: Vec<CommitSummary>,
    pub branch: Option<String>,
    pub branches: Vec<String>,
    pub has_prev: bool,
    pub has_next: bool,
}

pub(crate) fn git_error(error: impl std::fmt::Display) -> TreeError {
    TreeError::Other(error.to_string())
}

fn head_info(commit: &gix::Commit<'_>) -> HeadInfo {
    let full_id = commit.id.to_string();
    let short_id = full_id.chars().take(7).collect();
    let summary = commit
        .message_raw_sloppy()
        .lines()
        .next()
        .map_or_else(String::new, |line| line.to_str_lossy().trim().to_string());
    HeadInfo {
        full_id,
        short_id,
        summary,
    }
}

/// Список коротких имён локальных веток, отсортированный по алфавиту.
fn list_branch_names(repo: &gix::Repository) -> Vec<String> {
    crate::git::default_branch::branch_names(repo)
}

/// Возвращает идентификатор коммита выбранной локальной ветки.
fn resolve_branch(
    repo: &gix::Repository,
    branch: &str,
) -> Result<(String, gix::ObjectId), TreeError> {
    if !list_branch_names(repo).iter().any(|name| name == branch) {
        return Err(TreeError::BranchNotFound);
    }
    let full_name = format!("refs/heads/{branch}");
    let reference = repo
        .find_reference(full_name.as_str())
        .map_err(|_| TreeError::BranchNotFound)?;
    let id = reference
        .try_id()
        .ok_or(TreeError::BranchNotFound)?
        .detach();
    Ok((branch.to_string(), id))
}

/// Находит коммит по полному/сокращённому SHA, выбранной ветке или ветке по умолчанию.
///
/// Возвращает `Ok(None)` только для пустого репозитория без явного выбора.
fn resolve_commit<'repo>(
    repo: &'repo gix::Repository,
    target: BrowseRef<'_>,
) -> Result<Option<(Option<String>, gix::Commit<'repo>)>, TreeError> {
    match target {
        BrowseRef::Commit(rev) => {
            let id = repo
                .rev_parse_single(rev)
                .map_err(|_| TreeError::CommitNotFound)?;
            let commit = repo
                .find_commit(id.detach())
                .map_err(|_| TreeError::CommitNotFound)?;
            Ok(Some((None, commit)))
        }
        BrowseRef::Branch(branch) => {
            let (name, id) = resolve_branch(repo, branch)?;
            let commit = repo.find_commit(id).map_err(git_error)?;
            Ok(Some((Some(name), commit)))
        }
        BrowseRef::Default => {
            let Some(branch) = crate::git::default_branch::resolve(repo) else {
                return Ok(None);
            };
            let commit = repo.find_commit(branch.commit_id).map_err(git_error)?;
            Ok(Some((Some(branch.name), commit)))
        }
    }
}

fn open_tree_from<'repo>(
    root: &gix::Tree<'repo>,
    components: &[String],
) -> Result<gix::Tree<'repo>, TreeError> {
    let entry = root
        .lookup_entry(components.iter().map(String::as_str))
        .map_err(git_error)?
        .ok_or(TreeError::NotFound)?;
    if !entry.mode().is_tree() {
        return Err(TreeError::NotDirectory);
    }
    entry
        .object()
        .map_err(git_error)?
        .try_into_tree()
        .map_err(|_| TreeError::NotDirectory)
}

fn lookup_file<'repo>(
    root: &gix::Tree<'repo>,
    components: &[String],
) -> Result<gix::object::tree::Entry<'repo>, TreeError> {
    let (file_name, parents) = components.split_last().ok_or(TreeError::NotFound)?;
    let tree = if parents.is_empty() {
        root.clone()
    } else {
        open_tree_from(root, parents)?
    };
    tree.find_entry(file_name.as_str())
        .map(|entry| entry.to_owned())
        .ok_or(TreeError::NotFound)
}

/// Читает список файлов и каталогов по пути `components` от корня ветки по умолчанию.
pub fn tree_view(path: &Path, components: &[String]) -> Result<TreeView, TreeError> {
    tree_view_at(path, BrowseRef::Default, components)
}

/// Читает список файлов и каталогов по пути `components` в выбранной ветке
/// или коммите.
pub fn tree_view_at(
    path: &Path,
    target: BrowseRef<'_>,
    components: &[String],
) -> Result<TreeView, TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let Some((branch, commit)) = resolve_commit(&repo, target)? else {
        return if components.is_empty() {
            Ok(TreeView {
                entries: Vec::new(),
                head: None,
                branch: None,
                branches: Vec::new(),
            })
        } else {
            Err(TreeError::NoHead)
        };
    };

    let branches = list_branch_names(&repo);
    let head = head_info(&commit);
    let root = commit.tree().map_err(git_error)?;
    let tree = if components.is_empty() {
        root
    } else {
        open_tree_from(&root, components)?
    };
    let mut entries = Vec::new();

    for entry in tree.iter() {
        let entry = entry.map_err(git_error)?;
        let kind = entry.kind();
        let name = entry.filename().to_str_lossy().into_owned();
        let size = match kind {
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => repo
                .find_header(entry.object_id())
                .ok()
                .map(|header| header.size()),
            EntryKind::Tree | EntryKind::Commit => None,
        };
        entries.push(TreeEntry {
            name,
            is_dir: kind == EntryKind::Tree,
            is_submodule: kind == EntryKind::Commit,
            size,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(TreeView {
        entries,
        head: Some(head),
        branch,
        branches,
    })
}

/// Читает файл по пути `components` от корня ветки по умолчанию.
pub fn blob_view(path: &Path, components: &[String]) -> Result<BlobView, TreeError> {
    blob_view_at(path, BrowseRef::Default, components)
}

/// Читает файл по пути `components` в выбранной ветке или коммите.
pub fn blob_view_at(
    path: &Path,
    target: BrowseRef<'_>,
    components: &[String],
) -> Result<BlobView, TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let Some((branch, commit)) = resolve_commit(&repo, target)? else {
        return Err(TreeError::NoHead);
    };
    let branches = list_branch_names(&repo);
    let head = head_info(&commit);
    let root = commit.tree().map_err(git_error)?;
    let entry = lookup_file(&root, components)?;
    let kind = entry.mode().kind();
    if matches!(kind, EntryKind::Tree | EntryKind::Commit) {
        return Err(TreeError::NotFile);
    }

    let oid = entry.object_id();
    let size = repo.find_header(oid).map_err(git_error)?.size();
    let content = if size > MAX_BLOB_PREVIEW_BYTES {
        BlobContent::TooLarge
    } else {
        let blob = repo.find_blob(oid).map_err(git_error)?;
        if blob.data.iter().take(8192).any(|&byte| byte == 0) {
            BlobContent::Binary
        } else {
            BlobContent::Text(String::from_utf8_lossy(&blob.data).into_owned())
        }
    };

    Ok(BlobView {
        size,
        content,
        is_symlink: kind == EntryKind::Link,
        head: Some(head),
        branch,
        branches,
    })
}

fn format_commit_date(time: gix::date::Time) -> String {
    time.format_or_unix(gix::date::time::format::ISO8601)
}

/// Собирает краткие данные коммита для истории и diff-страниц.
pub(crate) fn commit_summary(commit: &gix::Commit<'_>) -> Result<CommitSummary, TreeError> {
    let author = commit.author().ok();
    let author_name = author
        .map(|signature| signature.name.to_str_lossy().trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "неизвестно".to_string());
    let id = commit.id.to_string();
    let short_id = id.chars().take(7).collect();
    let raw_message = commit.message_raw_sloppy();
    let message = raw_message.to_str_lossy().trim_end().to_string();
    let summary = raw_message
        .lines()
        .next()
        .map_or_else(String::new, |line| line.to_str_lossy().trim().to_string());
    let date_label = commit
        .time()
        .map_or_else(|_| String::new(), format_commit_date);
    let signature = commit
        .signature()
        .map_err(git_error)?
        .map(|(armor, signed_data)| CommitSignature {
            armor: armor.to_str_lossy().into_owned(),
            signed_data: signed_data.to_bstring().into(),
        });
    Ok(CommitSummary {
        id,
        short_id,
        summary,
        message,
        author: author_name,
        date_label,
        is_merge: commit.parent_ids().count() > 1,
        signature,
    })
}

/// Читает страницу истории коммитов выбранной ветки (от новых к старым).
///
/// `branch` — короткое имя ветки или `None` для ветки по умолчанию.
/// `page` — номер страницы с единицы, `per_page` — размер страницы.
pub fn history_view(
    path: &Path,
    branch: Option<&str>,
    page: usize,
    per_page: usize,
) -> Result<HistoryView, TreeError> {
    let repo = gix::open(path).map_err(git_error)?;
    let branches = list_branch_names(&repo);
    let target = branch.map_or(BrowseRef::Default, BrowseRef::Branch);
    let Some((branch, commit)) = resolve_commit(&repo, target)? else {
        return Ok(HistoryView {
            commits: Vec::new(),
            branch: None,
            branches,
            has_prev: false,
            has_next: false,
        });
    };
    let branch_id = commit.id;
    if per_page == 0 {
        return Ok(HistoryView {
            commits: Vec::new(),
            branch,
            branches,
            has_prev: false,
            has_next: false,
        });
    }

    let page = page.max(1);
    let skip = (page - 1).saturating_mul(per_page);
    let mut commits = Vec::with_capacity(per_page);
    let mut skipped = 0_usize;
    let mut has_next = false;

    let walk = repo
        .rev_walk([branch_id])
        .sorting(gix::revision::walk::Sorting::ByCommitTime(
            gix::revision::walk::CommitTimeOrder::NewestFirst,
        ))
        .all()
        .map_err(git_error)?;

    for info in walk {
        let info = info.map_err(git_error)?;
        if skipped < skip {
            skipped += 1;
            continue;
        }
        if commits.len() == per_page {
            has_next = true;
            break;
        }
        let commit = info.object().map_err(git_error)?;
        commits.push(commit_summary(&commit)?);
    }

    Ok(HistoryView {
        commits,
        branch,
        branches,
        has_prev: page > 1 && skipped > 0,
        has_next,
    })
}

/// Человекочитаемый размер файла.
#[must_use]
pub fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;

    if bytes < KB {
        return format!("{bytes} B");
    }
    let (factor, unit) = if bytes < MB {
        (KB, "KB")
    } else if bytes < GB {
        (MB, "MB")
    } else if bytes < TB {
        (GB, "GB")
    } else {
        (TB, "TB")
    };
    let whole = bytes / factor;
    let tenth = (bytes % factor) * 10 / factor;
    if tenth == 0 {
        format!("{whole} {unit}")
    } else {
        format!("{whole}.{tenth} {unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_languages_by_filename_and_extension() {
        assert_eq!(language_for_filename("src/main.rs"), Some("Rust"));
        assert_eq!(language_for_filename("Cargo.toml"), Some("Rust"));
        assert_eq!(language_for_filename("Makefile"), Some("Makefile"));
        assert_eq!(language_for_filename("CMakeLists.txt"), Some("CMake"));
        assert_eq!(language_for_filename("script.sh"), Some("Shell"));
        assert_eq!(language_for_filename("README.md"), None);
        assert_eq!(language_for_filename("123"), None);
    }

    #[test]
    fn returns_all_languages_sorted_by_file_count() {
        let languages = detect_languages_from_names([
            "src/main.rs",
            "src/lib.rs",
            "build.rs",
            "main.c",
            "script.py",
            "README.md",
        ]);
        assert_eq!(
            languages,
            vec![
                LanguageShare {
                    name: "Rust",
                    percent: 60
                },
                LanguageShare {
                    name: "C",
                    percent: 20
                },
                LanguageShare {
                    name: "Python",
                    percent: 20
                },
            ]
        );
    }

    #[test]
    fn hides_incidental_languages_below_share_threshold() {
        // Похоже на i2pd: C++-проект с одним Go-файлом-обёрткой и парой
        // служебных файлов. Go и CSS не должны попадать в список языков.
        let mut names: Vec<String> = (0..100).map(|i| format!("src/file{i}.cpp")).collect();
        names.extend((0..80).map(|i| format!("src/header{i}.h")));
        names.push("libi2pd_wrapper/api.go".to_string());
        names.push("docs/style.css".to_string());
        names.push("docs/print.css".to_string());
        names.push("Dockerfile".to_string());

        let languages = detect_languages_from_names(names.iter().map(String::as_str));
        assert_eq!(
            languages,
            vec![LanguageShare {
                name: "C++",
                percent: 98
            }]
        );
    }

    #[test]
    fn c_headers_follow_c_when_there_is_no_cpp() {
        let languages = detect_languages_from_names(["src/main.c", "src/util.c", "src/util.h"]);
        assert_eq!(
            languages,
            vec![LanguageShare {
                name: "C",
                percent: 100
            }]
        );
    }

    #[test]
    fn c_headers_count_as_cpp_in_a_cpp_project() {
        let mut names: Vec<String> = (0..10).map(|i| format!("src/file{i}.cpp")).collect();
        names.extend((0..10).map(|i| format!("src/file{i}.h")));
        names.push("src/legacy.c".to_string());
        names.push("src/legacy2.c".to_string());

        let languages = detect_languages_from_names(names.iter().map(String::as_str));
        assert_eq!(
            languages,
            vec![
                LanguageShare {
                    name: "C++",
                    percent: 91
                },
                LanguageShare {
                    name: "C",
                    percent: 9
                },
            ]
        );
    }

    #[test]
    fn tie_breaks_alphabetically_and_keeps_all_matches() {
        let languages = detect_languages_from_names([
            "main.c", "main.cpp", "main.go", "main.rs", "setup.py", "tool.ts", "tool.js",
        ]);
        let names: Vec<&str> = languages.iter().map(|language| language.name).collect();
        assert_eq!(
            names,
            vec![
                "C",
                "C++",
                "Go",
                "JavaScript",
                "Python",
                "Rust",
                "TypeScript"
            ]
        );
    }

    fn write_test_commit(
        repo: &gix::Repository,
        message: &str,
        seconds: i64,
        parent: Option<gix::ObjectId>,
        file_name: &str,
        content: &[u8],
    ) -> gix::ObjectId {
        let blob = repo.write_blob(content).unwrap().detach();
        let mut entries = vec![gix::objs::tree::Entry {
            mode: EntryKind::Blob.into(),
            filename: file_name.into(),
            oid: blob,
        }];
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
            parents: parent.into_iter().collect(),
            author: signature.clone(),
            committer: signature,
            encoding: None,
            message: format!("{message}\n").into(),
            extra_headers: Vec::new(),
        })
        .unwrap()
        .detach()
    }

    fn repo_with_history() -> (tempfile::TempDir, gix::ObjectId, gix::ObjectId) {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let first = write_test_commit(&repo, "first", 100, None, "file.txt", b"old\n");
        let second = write_test_commit(
            &repo,
            "second\n\nbody line",
            200,
            Some(first),
            "file.txt",
            b"new\n",
        );
        repo.reference(
            "refs/heads/main",
            second,
            gix::refs::transaction::PreviousValue::MustNotExist,
            "",
        )
        .unwrap();
        std::fs::write(dir.path().join("HEAD"), "ref: refs/heads/main\n").unwrap();
        (dir, first, second)
    }

    #[test]
    fn history_is_paginated_newest_first() {
        let (dir, first, second) = repo_with_history();

        let page1 = history_view(dir.path(), None, 1, 1).unwrap();
        assert_eq!(page1.branch.as_deref(), Some("main"));
        assert_eq!(page1.commits.len(), 1);
        assert_eq!(page1.commits[0].id, second.to_string());
        assert_eq!(page1.commits[0].summary, "second");
        assert_eq!(page1.commits[0].message, "second\n\nbody line");
        assert_eq!(page1.commits[0].author, "Tester");
        assert_eq!(page1.commits[0].date_label, "1970-01-01 00:03:20 +0000");
        assert!(page1.commits[0].signature.is_none());
        assert!(!page1.has_prev);
        assert!(page1.has_next);

        let page2 = history_view(dir.path(), None, 2, 1).unwrap();
        assert_eq!(page2.commits.len(), 1);
        assert_eq!(page2.commits[0].id, first.to_string());
        assert_eq!(page2.commits[0].summary, "first");
        assert!(page2.has_prev);
        assert!(!page2.has_next);

        let page3 = history_view(dir.path(), None, 3, 1).unwrap();
        assert!(page3.commits.is_empty());
        assert!(page3.has_prev);
        assert!(!page3.has_next);
    }

    #[test]
    fn old_commit_tree_and_blob_are_readable() {
        let (dir, first, _second) = repo_with_history();
        let old_rev = first.to_string();

        let tree = tree_view_at(dir.path(), BrowseRef::Commit(&old_rev), &[]).unwrap();
        assert!(tree.branch.is_none());
        assert_eq!(tree.head.as_ref().unwrap().full_id, old_rev);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(tree.entries[0].name, "file.txt");

        let blob = blob_view_at(
            dir.path(),
            BrowseRef::Commit(old_rev.get(..7).unwrap()),
            &["file.txt".to_string()],
        )
        .unwrap();
        match blob.content {
            BlobContent::Text(text) => assert_eq!(text, "old\n"),
            other => panic!("unexpected content: {other:?}"),
        }

        let current = blob_view(dir.path(), &["file.txt".to_string()]).unwrap();
        match current.content {
            BlobContent::Text(text) => assert_eq!(text, "new\n"),
            other => panic!("unexpected content: {other:?}"),
        }

        let missing = tree_view_at(dir.path(), BrowseRef::Commit("deadbeef1234"), &[]);
        assert!(matches!(missing, Err(TreeError::CommitNotFound)));
    }

    #[test]
    fn branch_selection_reads_tree_blob_and_history() {
        let (dir, _first, second) = repo_with_history();
        let repo = gix::open(dir.path()).unwrap();
        let dev = write_test_commit(&repo, "dev-only", 300, Some(second), "file.txt", b"dev\n");
        repo.reference(
            "refs/heads/feature/dev",
            dev,
            gix::refs::transaction::PreviousValue::MustNotExist,
            "",
        )
        .unwrap();
        drop(repo);

        let tree = tree_view_at(dir.path(), BrowseRef::Branch("feature/dev"), &[]).unwrap();
        assert_eq!(tree.branch.as_deref(), Some("feature/dev"));
        assert_eq!(
            tree.branches,
            vec!["feature/dev".to_string(), "main".to_string()]
        );
        assert_eq!(tree.head.as_ref().unwrap().summary, "dev-only");

        let blob = blob_view_at(
            dir.path(),
            BrowseRef::Branch("feature/dev"),
            &["file.txt".to_string()],
        )
        .unwrap();
        assert_eq!(blob.branch.as_deref(), Some("feature/dev"));
        match blob.content {
            BlobContent::Text(text) => assert_eq!(text, "dev\n"),
            other => panic!("unexpected content: {other:?}"),
        }

        let history = history_view(dir.path(), Some("feature/dev"), 1, 50).unwrap();
        assert_eq!(history.branch.as_deref(), Some("feature/dev"));
        assert_eq!(history.commits.len(), 3);
        assert_eq!(history.commits[0].summary, "dev-only");
        assert_eq!(history.commits[1].summary, "second");
        assert_eq!(history.commits[1].message, "second\n\nbody line");
        assert_eq!(history.branches.len(), 2);

        let default_tree = tree_view(dir.path(), &[]).unwrap();
        assert_eq!(default_tree.branch.as_deref(), Some("main"));

        let missing = tree_view_at(dir.path(), BrowseRef::Branch("missing"), &[]);
        assert!(matches!(missing, Err(TreeError::BranchNotFound)));
        let missing_history = history_view(dir.path(), Some("missing"), 1, 50);
        assert!(matches!(missing_history, Err(TreeError::BranchNotFound)));
    }

    #[test]
    fn empty_repository_has_empty_history() {
        let dir = tempfile::tempdir().unwrap();
        gix::init_bare(dir.path()).unwrap();
        let history = history_view(dir.path(), None, 1, 50).unwrap();
        assert!(history.commits.is_empty());
        assert!(history.branch.is_none());
        assert!(!history.has_prev);
        assert!(!history.has_next);
    }

    #[test]
    fn formats_sizes_with_binary_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1024), "1 KB");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(1024 * 1024), "1 MB");
        assert_eq!(format_size(1024 * 1024 * 3 / 2), "1.5 MB");
        assert_eq!(format_size(1024 * 1024 * 1024), "1 GB");
        assert_eq!(format_size(1024_u64.pow(4)), "1 TB");
    }
}
