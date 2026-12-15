use gix::create::{Kind, Options, into};
use std::path::Path;

/// Создаёт новый bare-репозиторий. Не пересоздаёт и не изменяет существующий путь.
pub fn create_bare_repo(path: &Path) -> anyhow::Result<()> {
    if path.exists() {
        anyhow::bail!("Repository already exists");
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    into(path, Kind::Bare, Options::default())
        .map_err(|e| anyhow::anyhow!("Failed to init bare repo at {}: {e}", path.display()))?;
    Ok(())
}
