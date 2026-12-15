//! Pull-зеркала: фоновый `git fetch` через `gix` без системного `git`.
//!
//! Каждое зеркало — это обычный bare-репозиторий, в метаданных которого лежит
//! `MirrorConfig`. Планировщик раз в `[mirror] tick_seconds` смотрит, какие
//! зеркала пора обновить, и запускает fetch в `spawn_blocking`.
//!
//! Синхронизация всегда принудительная для `refs/heads/*` и `refs/tags/*`,
//! удалённые на upstream ветки/теги удаляются локально. `HEAD` зеркала
//! переставляется на ветку по умолчанию upstream.

use crate::{
    config::Config,
    repo_meta::{MirrorConfig, MirrorEntry, RepositoryMetadataManager},
};
use gix::bstr::ByteSlice;
use gix::remote::{Direction, fetch::Tags};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

/// Глобальная блокировка, чтобы ручная и фоновая синхронизация не пересекались.
static MIRROR_LOCK: Mutex<()> = Mutex::const_new(());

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

async fn run_fetch(repo_path: PathBuf, mirror: MirrorConfig) -> anyhow::Result<String> {
    tokio::task::spawn_blocking(move || fetch_blocking(&repo_path, &mirror))
        .await
        .map_err(|e| anyhow::anyhow!("mirror task panicked: {e}"))?
}

fn fetch_blocking(repo_path: &Path, mirror: &MirrorConfig) -> anyhow::Result<String> {
    let repo = gix::open(repo_path)
        .map_err(|e| anyhow::anyhow!("Cannot open {}: {e}", repo_path.display()))?;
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

    let prepare = connection.prepare_fetch(
        gix::progress::Discard,
        gix::remote::ref_map::Options::default(),
    )?;
    let outcome = prepare.receive(gix::progress::Discard, &AtomicBool::new(false))?;

    let remote_refs = remote_ref_names(&outcome.ref_map.remote_refs);
    prune_missing_refs(&repo, &remote_refs)?;
    update_head(&repo, &outcome.ref_map.remote_refs)?;

    let changed = matches!(outcome.status, gix::remote::fetch::Status::Change { .. });
    Ok(format!(
        "refs in map: {}, pack received: {changed}",
        outcome.ref_map.mappings.len()
    ))
}

fn remote_ref_names(remote_refs: &[gix::protocol::handshake::Ref]) -> HashSet<Vec<u8>> {
    remote_refs
        .iter()
        .map(|reference| match reference {
            gix::protocol::handshake::Ref::Direct { full_ref_name, .. }
            | gix::protocol::handshake::Ref::Peeled { full_ref_name, .. } => full_ref_name.to_vec(),
            gix::protocol::handshake::Ref::Symbolic { target, .. }
            | gix::protocol::handshake::Ref::Unborn { target, .. } => target.to_vec(),
        })
        .collect()
}

/// Удаляет локальные ветки и теги, которых больше нет на upstream.
fn prune_missing_refs(
    repo: &gix::Repository,
    remote_refs: &HashSet<Vec<u8>>,
) -> anyhow::Result<()> {
    let mut stale = Vec::new();
    for reference in repo.references()?.all()? {
        let reference = reference?;
        let name = reference.name();
        let bytes: &[u8] = name.as_bstr();
        let managed = bytes.starts_with(b"refs/heads/") || bytes.starts_with(b"refs/tags/");
        if managed && !remote_refs.contains(bytes) {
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

/// Переставляет `HEAD` bare-репозитория на ветку по умолчанию upstream.
fn update_head(
    repo: &gix::Repository,
    remote_refs: &[gix::protocol::handshake::Ref],
) -> anyhow::Result<()> {
    let Some(target) = remote_refs.iter().find_map(|reference| match reference {
        gix::protocol::handshake::Ref::Symbolic {
            full_ref_name,
            target,
            ..
        }
        | gix::protocol::handshake::Ref::Unborn {
            full_ref_name,
            target,
            ..
        } if full_ref_name.to_str_lossy() == "HEAD" => Some(target.clone()),
        _ => None,
    }) else {
        return Ok(());
    };

    if !target.starts_with(b"refs/heads/") {
        return Ok(());
    }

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
}
