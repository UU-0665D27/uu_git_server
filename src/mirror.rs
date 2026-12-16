//! Pull-зеркала: фоновый `git fetch` через `gix` без системного `git`.
//!
//! Каждое зеркало — это обычный bare-репозиторий, в метаданных которого лежит
//! `MirrorConfig`. Планировщик раз в `[mirror] tick_seconds` смотрит, какие
//! зеркала пора обновить, и запускает fetch в `spawn_blocking`.
//!
//! Синхронизация принудительная. По умолчанию берутся все ветки upstream
//! (`sync_all_branches = true`), либо только выбранные `branches`; теги
//! синхронизируются всегда. Лишние локальные ветки/теги удаляются, `HEAD`
//! переставляется на ветку по умолчанию upstream (или на доступную ветку).

use crate::{
    config::Config,
    repo_meta::{MirrorConfig, MirrorEntry, RepositoryMetadataManager},
};
use gix::bstr::ByteSlice;
use gix::remote::{Direction, fetch::Tags};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

/// Глобальная блокировка, чтобы ручная и фоновая синхронизация не пересекались.
pub(crate) static MIRROR_LOCK: Mutex<()> = Mutex::const_new(());

/// HTTP/2-серверы (в частности GitHub) могут сбрасывать долгий поток при медленном
/// интернете; HTTP/1.1 стабильно тянет большие паки.
const MIRROR_HTTP_VERSION_OVERRIDE: &str = "http.version=HTTP/1.1";
const FETCH_ATTEMPTS: usize = 3;
const FETCH_RETRY_BASE_DELAY: Duration = Duration::from_secs(5);

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Запускает фоновый планировщик зеркал.
pub fn spawn(config: Config) {
    tokio::spawn(async move {
        run(&config).await;
    });
}

async fn run(config: &Config) {
    if !config.mirror.enabled {
        info!("Mirror scheduler is disabled by config");
        return;
    }

    let tick_seconds = config.mirror.tick_seconds.max(1);
    let started_at = now_ts();
    let mut ticker = tokio::time::interval(Duration::from_secs(tick_seconds));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    info!(
        interval_minutes = config.mirror.interval_minutes,
        tick_seconds, "Mirror scheduler started"
    );

    loop {
        ticker.tick().await;
        if let Err(e) = tick_once(config, started_at).await {
            error!("Mirror scheduler tick failed: {e:#}");
        }
    }
}

async fn tick_once(config: &Config, started_at: i64) -> anyhow::Result<()> {
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let mirrors = metadata_mgr.list_enabled_mirrors().await?;
    let now = now_ts();

    for entry in mirrors {
        let interval_minutes = entry
            .mirror
            .interval_minutes
            .unwrap_or(config.mirror.interval_minutes)
            .max(1);
        if !is_due(&entry, interval_minutes, now, started_at) {
            continue;
        }

        info!(
            repo = format!("{}/{}", entry.owner, entry.repo),
            url = %entry.mirror.url,
            "Mirror sync started"
        );
        let _guard = MIRROR_LOCK.lock().await;
        sync_entry(&metadata_mgr, &config.general.repos_base, &entry).await;
    }

    Ok(())
}

/// Пора ли синхронизировать зеркало. Для новых зеркал старт размазывается
/// детерминированным «джиттером», чтобы не бить по upstream всем сразу.
fn is_due(entry: &MirrorEntry, interval_minutes: u64, now: i64, started_at: i64) -> bool {
    let interval = i64::try_from(interval_minutes.saturating_mul(60)).unwrap_or(i64::MAX);
    let jitter = stable_jitter(&entry.owner, &entry.repo, interval);

    entry.mirror.last_sync_at.map_or_else(
        || now >= started_at.saturating_add(jitter.min(interval)),
        |last| now >= last.saturating_add(interval).saturating_add(jitter),
    )
}

/// Стабильный джиттер в диапазоне `0..=min(interval/4, 300)` секунд.
fn stable_jitter(owner: &str, repo: &str, interval: i64) -> i64 {
    let mut hash = 1_469_598_103_934_665_603_u64;
    for byte in owner
        .bytes()
        .chain(std::iter::once(b'/'))
        .chain(repo.bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    let max = (interval / 4).clamp(1, 300);
    i64::try_from(hash % u64::try_from(max).unwrap_or(1)).unwrap_or(0)
}

async fn sync_entry(
    metadata_mgr: &RepositoryMetadataManager,
    repos_base: &Path,
    entry: &MirrorEntry,
) {
    let repo_path = repos_base.join(&entry.owner).join(&entry.repo);
    let result = run_fetch(repo_path, entry.mirror.clone()).await;
    write_status(metadata_mgr, &entry.owner, &entry.repo, result).await;
}

async fn write_status(
    metadata_mgr: &RepositoryMetadataManager,
    owner: &str,
    repo: &str,
    result: anyhow::Result<String>,
) {
    let synced_at = now_ts();
    match result {
        Ok(summary) => {
            info!("Mirror {owner}/{repo} synced: {summary}");
            if let Err(e) = metadata_mgr
                .update_mirror_status(owner, repo, synced_at, "ok", None)
                .await
            {
                warn!("Failed to save mirror status for {owner}/{repo}: {e:#}");
            }
        }
        Err(e) => {
            let message = format!("{e:#}");
            warn!("Mirror {owner}/{repo} sync failed: {message}");
            if let Err(e) = metadata_mgr
                .update_mirror_status(owner, repo, synced_at, "error", Some(&message))
                .await
            {
                warn!("Failed to save mirror error for {owner}/{repo}: {e:#}");
            }
        }
    }
}

/// Ручная синхронизация из GUI. Возвращает краткий итог или ошибку.
pub async fn sync_now(repos_base: &Path, owner: &str, repo: &str) -> anyhow::Result<String> {
    let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
    let metadata = metadata_mgr.get_metadata(owner, repo).await?;
    let Some(mirror) = metadata.mirror else {
        anyhow::bail!("Зеркало для этого репозитория не настроено");
    };

    let _guard = MIRROR_LOCK.lock().await;
    let repo_path = repos_base.join(owner).join(repo);
    let result = run_fetch(repo_path, mirror).await;
    let status = result.as_ref().map_or_else(
        |e| Err(anyhow::anyhow!(format!("{e:#}"))),
        |summary| Ok(summary.clone()),
    );
    write_status(&metadata_mgr, owner, repo, result).await;
    status
}

/// Проверяет и нормализует короткое имя ветки из формы/query.
pub fn normalize_branch_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Имя ветки не может быть пустым");
    }
    let name = trimmed.strip_prefix("refs/heads/").unwrap_or(trimmed);
    if name.is_empty() {
        return Err("Имя ветки не может быть пустым");
    }
    if name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
        || name.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || Path::new(part).extension().is_some_and(|ext| ext == "lock")
        })
    {
        return Err("Недопустимое имя ветки");
    }
    Ok(name.to_string())
}

fn fetch_refspecs(mirror: &MirrorConfig) -> Vec<String> {
    let mut specs = Vec::new();
    if mirror.sync_all_branches {
        specs.push("+refs/heads/*:refs/heads/*".to_string());
    } else {
        for branch in &mirror.branches {
            specs.push(format!("+refs/heads/{branch}:refs/heads/{branch}"));
        }
    }
    specs.push("+refs/tags/*:refs/tags/*".to_string());
    specs
}

/// Разделяет рекламируемые upstream ссылки на ветки и теги.
fn remote_names(
    remote_refs: &[gix::protocol::handshake::Ref],
) -> (BTreeSet<Vec<u8>>, BTreeSet<Vec<u8>>) {
    let mut branches = BTreeSet::new();
    let mut tags = BTreeSet::new();
    for reference in remote_refs {
        let full_ref_name = match reference {
            gix::protocol::handshake::Ref::Direct { full_ref_name, .. }
            | gix::protocol::handshake::Ref::Peeled { full_ref_name, .. } => full_ref_name,
            gix::protocol::handshake::Ref::Symbolic { .. }
            | gix::protocol::handshake::Ref::Unborn { .. } => continue,
        };
        let bytes: &[u8] = full_ref_name.as_bstr();
        if bytes.starts_with(b"refs/heads/") {
            branches.insert(bytes.to_vec());
        } else if bytes.starts_with(b"refs/tags/") {
            tags.insert(bytes.to_vec());
        }
    }
    (branches, tags)
}

/// Набор ссылок, которые должны остаться локально после синхронизации.
struct RefSelection {
    keep_branches: BTreeSet<Vec<u8>>,
    keep_refs: BTreeSet<Vec<u8>>,
}

fn select_refs(
    remote_refs: &[gix::protocol::handshake::Ref],
    mirror: &MirrorConfig,
) -> anyhow::Result<RefSelection> {
    let (remote_branches, remote_tags) = remote_names(remote_refs);
    let mut keep_branches = BTreeSet::new();
    if mirror.sync_all_branches {
        keep_branches.extend(remote_branches);
    } else {
        if mirror.branches.is_empty() {
            anyhow::bail!("Не выбрано ни одной ветки для синхронизации");
        }
        for branch in &mirror.branches {
            let full_name = format!("refs/heads/{branch}").into_bytes();
            if !remote_branches.contains(&full_name) {
                anyhow::bail!("Ветка '{branch}' не найдена на upstream");
            }
            keep_branches.insert(full_name);
        }
    }
    let mut keep_refs = keep_branches.clone();
    keep_refs.extend(remote_tags);
    Ok(RefSelection {
        keep_branches,
        keep_refs,
    })
}

async fn run_fetch(repo_path: PathBuf, mirror: MirrorConfig) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || fetch_with_retries(&repo_path, &mirror))
        .await
        .map_err(|e| anyhow::anyhow!("mirror task panicked: {e}"))?
}

fn open_mirror_repo(repo_path: &Path) -> anyhow::Result<gix::Repository> {
    gix::open_opts(
        repo_path,
        gix::open::Options::default().config_overrides([MIRROR_HTTP_VERSION_OVERRIDE]),
    )
    .map_err(|e| anyhow::anyhow!("Cannot open {}: {e}", repo_path.display()))
}

fn is_retryable_fetch_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<gix::Error>()
            .is_some_and(gix::Error::can_retry_lenient)
    })
}

fn retry_fetch(
    attempts: usize,
    base_delay: Duration,
    mut operation: impl FnMut() -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    let attempts = attempts.max(1);
    for attempt in 1..=attempts {
        match operation() {
            Ok(summary) => return Ok(summary),
            Err(error) if attempt < attempts && is_retryable_fetch_error(&error) => {
                let delay = base_delay.saturating_mul(u32::try_from(attempt).unwrap_or(u32::MAX));
                warn!(
                    attempt,
                    attempts,
                    delay_seconds = delay.as_secs(),
                    "Mirror fetch failed with a retryable error, retrying: {error:#}"
                );
                std::thread::sleep(delay);
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the final attempt always returns")
}

fn fetch_with_retries(repo_path: &Path, mirror: &MirrorConfig) -> anyhow::Result<String> {
    retry_fetch(FETCH_ATTEMPTS, FETCH_RETRY_BASE_DELAY, || {
        fetch_blocking(repo_path, mirror)
    })
}

fn fetch_blocking(repo_path: &Path, mirror: &MirrorConfig) -> anyhow::Result<String> {
    let repo = open_mirror_repo(repo_path)?;
    let url = gix::url::parse(mirror.url.as_str())?;
    let refspecs = fetch_refspecs(mirror);
    let remote = repo
        .remote_at(url)?
        .with_refspecs(refspecs.iter().map(String::as_str), Direction::Fetch)?
        .with_fetch_tags(Tags::None);

    let mut connection = remote.connect(Direction::Fetch)?;
    if !mirror.username.is_empty() {
        let username = mirror.username.clone();
        let password = mirror.password.clone();
        connection = connection.with_credentials(move |action| {
            let gix::credentials::helper::Action::Get(context) = action else {
                return Ok(None);
            };
            let next = gix::credentials::helper::NextAction::from(context);
            Ok(Some(gix::credentials::protocol::Outcome {
                credentials: gix::sec::identity::Credentials::UsernamePassword {
                    username: username.clone(),
                    password: password.clone(),
                    oauth_refresh_token: None,
                },
                next,
            }))
        });
    }

    let prepare = connection.prepare_fetch(
        gix::progress::Discard,
        gix::remote::ref_map::Options::default(),
    )?;
    let selection = select_refs(&prepare.ref_map().remote_refs, mirror)?;
    let outcome = prepare.receive(gix::progress::Discard, &AtomicBool::new(false))?;

    prune_unwanted_refs(&repo, &selection.keep_refs)?;
    update_head(
        &repo,
        &outcome.ref_map.remote_refs,
        &selection.keep_branches,
        mirror.head_branch.as_deref(),
    )?;

    let changed = matches!(outcome.status, gix::remote::fetch::Status::Change { .. });
    Ok(format!(
        "refs in map: {}, pack received: {changed}",
        outcome.ref_map.mappings.len()
    ))
}

/// Возвращает список веток, доступных на upstream (без скачивания объектов).
pub async fn list_upstream_branches(
    repo_path: PathBuf,
    mirror: MirrorConfig,
) -> anyhow::Result<Vec<String>> {
    tokio::task::spawn_blocking(move || list_upstream_branches_blocking(&repo_path, &mirror))
        .await
        .map_err(|e| anyhow::anyhow!("mirror branch listing task panicked: {e}"))?
}

fn list_upstream_branches_blocking(
    repo_path: &Path,
    mirror: &MirrorConfig,
) -> anyhow::Result<Vec<String>> {
    let repo = open_mirror_repo(repo_path)?;
    let url = gix::url::parse(mirror.url.as_str())?;
    let remote = repo
        .remote_at(url)?
        .with_refspecs(
            ["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"],
            Direction::Fetch,
        )?
        .with_fetch_tags(Tags::None);

    let mut connection = remote.connect(Direction::Fetch)?;
    if !mirror.username.is_empty() {
        let username = mirror.username.clone();
        let password = mirror.password.clone();
        connection = connection.with_credentials(move |action| {
            let gix::credentials::helper::Action::Get(context) = action else {
                return Ok(None);
            };
            let next = gix::credentials::helper::NextAction::from(context);
            Ok(Some(gix::credentials::protocol::Outcome {
                credentials: gix::sec::identity::Credentials::UsernamePassword {
                    username: username.clone(),
                    password: password.clone(),
                    oauth_refresh_token: None,
                },
                next,
            }))
        });
    }

    let (ref_map, _handshake) = connection.ref_map(
        gix::progress::Discard,
        gix::remote::ref_map::Options::default(),
    )?;
    let (remote_branches, _tags) = remote_names(&ref_map.remote_refs);
    let mut branches: Vec<String> = remote_branches
        .iter()
        .filter_map(|full_name| {
            full_name
                .strip_prefix(b"refs/heads/")
                .map(|name| String::from_utf8_lossy(name).into_owned())
        })
        .collect();
    branches.sort();
    Ok(branches)
}

/// Удаляет локальные ветки и теги, не входящие в выбранный набор.
fn prune_unwanted_refs(repo: &gix::Repository, keep: &BTreeSet<Vec<u8>>) -> anyhow::Result<()> {
    let mut stale = Vec::new();
    for reference in repo.references()?.all()? {
        let reference = reference?;
        let name = reference.name();
        let bytes: &[u8] = name.as_bstr();
        let managed = bytes.starts_with(b"refs/heads/") || bytes.starts_with(b"refs/tags/");
        if managed && !keep.contains(bytes) {
            stale.push(name.to_owned());
        }
    }

    for name in stale {
        if let Some(reference) = repo.try_find_reference(&name)? {
            reference.delete()?;
        }
    }
    Ok(())
}

fn upstream_head_target(remote_refs: &[gix::protocol::handshake::Ref]) -> Option<Vec<u8>> {
    remote_refs.iter().find_map(|reference| match reference {
        gix::protocol::handshake::Ref::Symbolic {
            full_ref_name,
            target,
            ..
        }
        | gix::protocol::handshake::Ref::Unborn {
            full_ref_name,
            target,
            ..
        } if full_ref_name.to_str_lossy() == "HEAD" => Some(target.to_vec()),
        _ => None,
    })
}

/// Переставляет `HEAD`: на явно выбранную ветку, если она синхронизируется;
/// иначе на ветку по умолчанию upstream; иначе на master/main/первую доступную.
fn update_head(
    repo: &gix::Repository,
    remote_refs: &[gix::protocol::handshake::Ref],
    keep_branches: &BTreeSet<Vec<u8>>,
    preferred_branch: Option<&str>,
) -> anyhow::Result<()> {
    let preferred_target = preferred_branch
        .map(|branch| format!("refs/heads/{branch}").into_bytes())
        .filter(|target| keep_branches.contains(target));
    let upstream_target = upstream_head_target(remote_refs)
        .filter(|target| target.starts_with(b"refs/heads/") && keep_branches.contains(target));
    let target = preferred_target.or(upstream_target).or_else(|| {
        [b"refs/heads/master".as_slice(), b"refs/heads/main"]
            .into_iter()
            .find_map(|preferred| {
                keep_branches
                    .contains(preferred)
                    .then(|| preferred.to_vec())
            })
            .or_else(|| keep_branches.iter().next().cloned())
    });
    let Some(target) = target else {
        return Ok(());
    };

    let head_path = repo.path().join("HEAD");
    std::fs::write(&head_path, format!("ref: {}\n", target.to_str_lossy()))
        .map_err(|e| anyhow::anyhow!("Cannot update {}: {e}", head_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_is_stable_and_bounded() {
        let first = stable_jitter("alice", "repo", 3_600);
        assert_eq!(first, stable_jitter("alice", "repo", 3_600));
        assert!((0..=300).contains(&first));
        assert_ne!(first, stable_jitter("bob", "repo", 3_600));
    }

    #[test]
    fn due_respects_interval_and_initial_jitter() {
        let mirror = MirrorConfig {
            url: "https://example.com/repo".to_string(),
            username: String::new(),
            password: String::new(),
            enabled: true,
            sync_all_branches: true,
            branches: Vec::new(),
            head_branch: None,
            interval_minutes: None,
            last_sync_at: Some(1_000),
            last_result: None,
            last_error: None,
        };
        let entry = MirrorEntry {
            owner: "alice".to_string(),
            repo: "repo".to_string(),
            mirror,
        };
        let jitter = stable_jitter("alice", "repo", 600);
        assert!(!is_due(&entry, 10, 1_000 + 600 + jitter - 1, 0));
        assert!(is_due(&entry, 10, 1_000 + 600 + jitter, 0));
    }

    fn mirror_config(sync_all: bool, branches: &[&str]) -> MirrorConfig {
        MirrorConfig {
            url: "https://example.com/repo".to_string(),
            username: String::new(),
            password: String::new(),
            enabled: true,
            sync_all_branches: sync_all,
            branches: branches.iter().map(ToString::to_string).collect(),
            head_branch: None,
            interval_minutes: None,
            last_sync_at: None,
            last_result: None,
            last_error: None,
        }
    }

    #[test]
    fn fetch_refspecs_cover_all_or_selected_branches() {
        assert_eq!(
            fetch_refspecs(&mirror_config(true, &[])),
            vec![
                "+refs/heads/*:refs/heads/*".to_string(),
                "+refs/tags/*:refs/tags/*".to_string()
            ]
        );
        assert_eq!(
            fetch_refspecs(&mirror_config(false, &["main", "release/1"])),
            vec![
                "+refs/heads/main:refs/heads/main".to_string(),
                "+refs/heads/release/1:refs/heads/release/1".to_string(),
                "+refs/tags/*:refs/tags/*".to_string()
            ]
        );
    }

    fn remote_direct(name: &str) -> gix::protocol::handshake::Ref {
        gix::protocol::handshake::Ref::Direct {
            full_ref_name: name.into(),
            object: gix::ObjectId::null(gix::hash::Kind::Sha1),
        }
    }

    fn remote_head(target: &str) -> gix::protocol::handshake::Ref {
        gix::protocol::handshake::Ref::Symbolic {
            full_ref_name: "HEAD".into(),
            target: target.into(),
            tag: None,
            object: gix::ObjectId::null(gix::hash::Kind::Sha1),
        }
    }

    #[test]
    fn selection_keeps_all_or_only_selected_branches_and_tags() {
        let refs = vec![
            remote_direct("refs/heads/main"),
            remote_direct("refs/heads/dev"),
            remote_direct("refs/tags/v1"),
        ];

        let all = select_refs(&refs, &mirror_config(true, &[])).unwrap();
        assert!(all.keep_branches.contains(b"refs/heads/main".as_slice()));
        assert!(all.keep_branches.contains(b"refs/heads/dev".as_slice()));
        assert!(all.keep_refs.contains(b"refs/tags/v1".as_slice()));

        let selected = select_refs(&refs, &mirror_config(false, &["dev"])).unwrap();
        assert!(
            !selected
                .keep_branches
                .contains(b"refs/heads/main".as_slice())
        );
        assert!(
            selected
                .keep_branches
                .contains(b"refs/heads/dev".as_slice())
        );
        assert!(selected.keep_refs.contains(b"refs/tags/v1".as_slice()));

        let missing = select_refs(&refs, &mirror_config(false, &["absent"]));
        assert!(missing.is_err());

        let empty = select_refs(&refs, &mirror_config(false, &[]));
        assert!(empty.is_err());
    }

    #[test]
    fn prune_removes_only_branches_and_tags_outside_keep_set() {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let oid = gix::ObjectId::null(gix::hash::Kind::Sha1);
        for name in [
            "refs/heads/main",
            "refs/heads/dev",
            "refs/tags/v1",
            "refs/notes/keep-me",
        ] {
            repo.reference(name, oid, gix::refs::transaction::PreviousValue::Any, "")
                .unwrap();
        }
        let mut keep = BTreeSet::new();
        keep.insert(b"refs/heads/main".to_vec());
        keep.insert(b"refs/tags/v1".to_vec());
        prune_unwanted_refs(&repo, &keep).unwrap();

        let names: Vec<String> = repo
            .references()
            .unwrap()
            .all()
            .unwrap()
            .map(|r| String::from_utf8_lossy(r.unwrap().name().as_bstr()).into_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "refs/heads/main".to_string(),
                "refs/notes/keep-me".to_string(),
                "refs/tags/v1".to_string(),
            ]
        );
    }

    #[test]
    fn update_head_prefers_upstream_or_available_branch() {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let refs = vec![
            remote_head("refs/heads/main"),
            remote_direct("refs/heads/main"),
            remote_direct("refs/heads/dev"),
        ];

        let mut keep = BTreeSet::new();
        keep.insert(b"refs/heads/dev".to_vec());
        update_head(&repo, &refs, &keep, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("HEAD")).unwrap(),
            "ref: refs/heads/dev\n"
        );

        let mut keep = BTreeSet::new();
        keep.insert(b"refs/heads/main".to_vec());
        keep.insert(b"refs/heads/dev".to_vec());
        update_head(&repo, &refs, &keep, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
    }

    #[test]
    fn update_head_keeps_manual_branch_when_still_synced() {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let refs = vec![
            remote_head("refs/heads/master"),
            remote_direct("refs/heads/master"),
            remote_direct("refs/heads/openssl"),
        ];

        let mut keep = BTreeSet::new();
        keep.insert(b"refs/heads/master".to_vec());
        keep.insert(b"refs/heads/openssl".to_vec());
        update_head(&repo, &refs, &keep, Some("openssl")).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("HEAD")).unwrap(),
            "ref: refs/heads/openssl\n"
        );

        // Если выбранная ветка больше не синхронизируется — возвращаемся к upstream.
        let mut keep = BTreeSet::new();
        keep.insert(b"refs/heads/master".to_vec());
        update_head(&repo, &refs, &keep, Some("openssl")).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("HEAD")).unwrap(),
            "ref: refs/heads/master\n"
        );
    }

    #[test]
    fn mirror_fetches_use_http_1_1_transport() {
        let dir = tempfile::tempdir().unwrap();
        gix::init_bare(dir.path()).unwrap();
        let repo = open_mirror_repo(dir.path()).unwrap();
        assert_eq!(
            repo.config_snapshot()
                .string("http.version")
                .map(|value| value.to_string()),
            Some("HTTP/1.1".to_string())
        );
    }

    fn retryable_test_error() -> anyhow::Error {
        anyhow::Error::new(gix::Error::from_error(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "transient timeout",
        )))
    }

    #[test]
    fn retry_fetch_retries_retryable_errors_until_success() {
        let mut calls = 0;
        let result = retry_fetch(3, Duration::ZERO, || {
            calls += 1;
            if calls < 3 {
                Err(retryable_test_error())
            } else {
                Ok("synced".to_string())
            }
        });
        assert_eq!(result.unwrap(), "synced");
        assert_eq!(calls, 3);
    }

    #[test]
    fn retry_fetch_stops_after_last_attempt_and_skips_permanent_errors() {
        let mut calls = 0;
        let result = retry_fetch(2, Duration::ZERO, || {
            calls += 1;
            Err(retryable_test_error())
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);

        let mut permanent_calls = 0;
        let result = retry_fetch(3, Duration::ZERO, || {
            permanent_calls += 1;
            Err(anyhow::anyhow!("permanent error"))
        });
        assert!(result.is_err());
        assert_eq!(permanent_calls, 1);
    }

    #[test]
    fn branch_names_are_normalized_and_validated() {
        assert_eq!(normalize_branch_name(" main "), Ok("main".to_string()));
        assert_eq!(
            normalize_branch_name("refs/heads/feature/x"),
            Ok("feature/x".to_string())
        );
        assert!(normalize_branch_name("").is_err());
        assert!(normalize_branch_name("bad..name").is_err());
        assert!(normalize_branch_name("bad name").is_err());
        assert!(normalize_branch_name("/leading").is_err());
        assert!(normalize_branch_name("a.lock").is_err());
    }
}
