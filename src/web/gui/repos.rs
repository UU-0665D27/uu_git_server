use gix::bstr::ByteSlice;
use std::collections::{BTreeMap, HashMap};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::UNIX_EPOCH;

/// Информация о найденном bare-репозитории для дашборда.
#[derive(Debug, Clone)]
pub struct RepoInfo {
    pub owner: String,
    pub repo: String,
    pub updated_ts: i64,
    pub languages: Vec<&'static str>,
}

type CachedLanguages = (String, Vec<&'static str>);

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

fn inspect_repo(path: &Path, fallback_ts: i64) -> (i64, Vec<&'static str>) {
    let Ok(repo) = gix::open(path) else {
        return (fallback_ts, Vec::new());
    };

    let updated_ts = repo
        .head_commit()
        .ok()
        .and_then(|commit| commit.time().ok())
        .map_or(fallback_ts, |time| time.seconds);

    let Ok(tree_id) = repo.head_tree_id() else {
        return (updated_ts, Vec::new());
    };
    let tree_key = tree_id.detach().to_string();

    if let Ok(cache) = LANGUAGE_CACHE.lock()
        && let Some((cached_key, languages)) = cache.get(path)
        && *cached_key == tree_key
    {
        return (updated_ts, languages.clone());
    }

    let languages = repo
        .head_tree()
        .map_or_else(|_| Vec::new(), |tree| detect_languages(&tree));

    if let Ok(mut cache) = LANGUAGE_CACHE.lock() {
        cache.insert(path.to_path_buf(), (tree_key, languages.clone()));
    }

    (updated_ts, languages)
}

#[derive(Default)]
struct LanguageCounter {
    counts: BTreeMap<&'static str, usize>,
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
        let name = entry.filename.to_str_lossy();
        if let Some(language) = language_for_filename(&name) {
            *self.counts.entry(language).or_insert(0) += 1;
        }
        ControlFlow::Continue(true)
    }
}

fn detect_languages(tree: &gix::Tree<'_>) -> Vec<&'static str> {
    let mut counter = LanguageCounter::default();
    if tree.traverse().breadthfirst(&mut counter).is_err() {
        return Vec::new();
    }

    let mut counts: Vec<(&'static str, usize)> = counter.counts.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    counts.into_iter().map(|(language, _)| language).collect()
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
) -> Vec<&'static str> {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for name in names {
        if let Some(language) = language_for_filename(name) {
            *counts.entry(language).or_insert(0) += 1;
        }
    }
    let mut counts: Vec<(&'static str, usize)> = counts.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    counts.into_iter().map(|(language, _)| language).collect()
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
        assert_eq!(languages, vec!["Rust", "C", "Python"]);
    }

    #[test]
    fn tie_breaks_alphabetically_and_keeps_all_matches() {
        let languages = detect_languages_from_names([
            "main.c",
            "main.cpp",
            "main.go",
            "main.rs",
            "setup.py",
            "tool.ts",
            "tool.js",
        ]);
        assert_eq!(
            languages,
            vec!["C", "C++", "Go", "JavaScript", "Python", "Rust", "TypeScript"]
        );
    }
}
