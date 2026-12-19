use mongodb::{Database, bson::doc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::{info, warn};

/// Видимость репозитория
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    Public,
    Private,
}

impl Visibility {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "private" => Some(Self::Private),
            _ => None,
        }
    }
}

/// Конфигурация и последнее состояние pull-зеркала.
///
/// Хранится вложенным документом `mirror` в `repo_metadata`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MirrorConfig {
    /// URL upstream-репозитория (http/https/ssh).
    pub url: String,
    /// Логин для upstream (необязательно).
    #[serde(default)]
    pub username: String,
    /// Пароль или токен для upstream (необязательно).
    #[serde(default)]
    pub password: String,
    /// Выполнять ли синхронизацию по таймеру.
    #[serde(default = "default_mirror_enabled")]
    pub enabled: bool,
    /// Синхронизировать все ветки upstream. Старые документы без поля
    /// сохраняют прежнее поведение (все ветки).
    #[serde(default = "default_sync_all_branches")]
    pub sync_all_branches: bool,
    /// Короткие имена отдельных веток upstream, если `sync_all_branches = false`.
    #[serde(default)]
    pub branches: Vec<String>,
    /// Ветка по умолчанию, выбранная вручную в настройках репозитория.
    /// Если она всё ещё синхронизируется, sync не переставляет `HEAD` на upstream.
    #[serde(default)]
    pub head_branch: Option<String>,
    /// Собственный интервал в минутах; `None` — глобальный из config.toml.
    #[serde(default)]
    pub interval_minutes: Option<u64>,
    /// Unix-время последней попытки синхронизации.
    #[serde(default)]
    pub last_sync_at: Option<i64>,
    /// `ok` или `error`.
    #[serde(default)]
    pub last_result: Option<String>,
    /// Текст последней ошибки, если была.
    #[serde(default)]
    pub last_error: Option<String>,
}

const fn default_mirror_enabled() -> bool {
    true
}

const fn default_sync_all_branches() -> bool {
    true
}

const fn default_issues_enabled() -> bool {
    true
}

/// Репозиторий, от которого создан форк.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkOrigin {
    pub owner: String,
    pub repo: String,
}

/// Метаданные репозитория
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryMetadata {
    pub visibility: Visibility,
    #[serde(default)]
    pub collaborators: Vec<String>,
    #[serde(default)]
    pub mirror: Option<MirrorConfig>,
    /// Включён ли раздел Issues. Для зеркал по умолчанию выключен.
    #[serde(default = "default_issues_enabled")]
    pub issues_enabled: bool,
    /// Непосредственный upstream-репозиторий, если это форк.
    #[serde(default)]
    pub fork_of: Option<ForkOrigin>,
}

impl Default for RepositoryMetadata {
    fn default() -> Self {
        Self {
            visibility: Visibility::Public,
            collaborators: Vec::new(),
            mirror: None,
            issues_enabled: true,
            fork_of: None,
        }
    }
}

/// Зеркало, готовое к синхронизации планировщиком.
#[derive(Debug, Clone)]
pub struct MirrorEntry {
    pub owner: String,
    pub repo: String,
    pub mirror: MirrorConfig,
}

/// Извлекает `owner`/`repo` из документа `repo_metadata`, с fallback на `_id`.
fn repository_from_document(document: &mongodb::bson::Document) -> Option<(String, String)> {
    if let (Ok(owner), Ok(repo)) = (document.get_str("owner"), document.get_str("repo")) {
        return Some((owner.to_string(), repo.to_string()));
    }
    let id = document.get_str("_id").ok()?;
    let (owner, repo) = id.split_once('/')?;
    Some((owner.to_string(), repo.to_string()))
}

/// Определяет, включены ли Issues, с учётом старых документов без поля.
fn issues_enabled_from_document(document: &mongodb::bson::Document, mirror_present: bool) -> bool {
    document
        .get_bool("issues_enabled")
        .ok()
        .unwrap_or(!mirror_present)
}

/// Строит документ метаданных для нового владельца по старому документу.
fn transferred_metadata_document(
    old: Option<mongodb::bson::Document>,
    old_owner: &str,
    repo: &str,
    new_owner: &str,
) -> mongodb::bson::Document {
    let mut document = old.unwrap_or_else(|| {
        doc! {
            "repo": repo,
            "visibility": Visibility::Public.as_str(),
            "collaborators": []
        }
    });
    document.insert("_id", format!("{new_owner}/{repo}"));
    document.insert("owner", new_owner);
    document.insert("repo", repo);
    if !document.contains_key("visibility") {
        document.insert("visibility", Visibility::Public.as_str());
    }
    let collaborators: Vec<mongodb::bson::Bson> =
        document.get_array("collaborators").map_or_default(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .filter(|name| *name != old_owner && *name != new_owner)
                .map(|name| mongodb::bson::Bson::String(name.to_string()))
                .collect()
        });
    document.insert("collaborators", collaborators);
    document
}

/// Менеджер метаданных репозиториев (хранилище в MongoDB).
pub struct RepositoryMetadataManager {
    db: Database,
}

impl RepositoryMetadataManager {
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    fn document_id(owner: &str, repo: &str) -> String {
        format!("{owner}/{repo}")
    }

    /// Проверяет доступ к репозиторию по уже загруженным метаданным
    /// (владелец-пользователь, коллабораторы и публичность).
    #[must_use]
    pub fn metadata_allows(metadata: &RepositoryMetadata, owner: &str, user: Option<&str>) -> bool {
        Self::metadata_allows_with_membership(metadata, owner, user, false)
    }

    /// То же, но с учётом членства в организации-владельце.
    #[must_use]
    pub fn metadata_allows_with_membership(
        metadata: &RepositoryMetadata,
        owner: &str,
        user: Option<&str>,
        owner_member: bool,
    ) -> bool {
        if metadata.visibility == Visibility::Public {
            return true;
        }

        let Some(username) = user else {
            return false;
        };
        // Псевдопользователь public предназначен только для чтения публичных репозиториев.
        if username == "public" {
            return false;
        }

        username == owner || owner_member || metadata.collaborators.iter().any(|c| c == username)
    }

    /// Асинхронная проверка доступа с учётом организации-владельца и
    /// администратора сайта (без повторной загрузки метаданных).
    pub async fn metadata_access_allowed(
        &self,
        metadata: &RepositoryMetadata,
        owner: &str,
        user: Option<&str>,
    ) -> bool {
        if Self::metadata_allows(metadata, owner, user) {
            return true;
        }
        let Some(username) = user else {
            return false;
        };
        if username == "public" {
            return false;
        }
        if crate::organizations::is_organization_member(&self.db, owner, username).await {
            return true;
        }
        crate::auth::User::is_admin_user(&self.db, username).await
    }

    /// Загрузить метаданные репозитория.
    pub async fn get_metadata(
        &self,
        owner: &str,
        repo: &str,
    ) -> anyhow::Result<RepositoryMetadata> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        let document = collection
            .find_one(doc! { "_id": Self::document_id(owner, repo) })
            .await?;

        let Some(document) = document else {
            return Ok(RepositoryMetadata::default());
        };

        let visibility = document
            .get_str("visibility")
            .ok()
            .and_then(Visibility::parse)
            .unwrap_or(Visibility::Public);
        let collaborators = document.get_array("collaborators").map_or_else(
            |_| Vec::new(),
            |items| {
                items
                    .iter()
                    .filter_map(|value| value.as_str().map(ToOwned::to_owned))
                    .collect()
            },
        );
        let mirror =
            document.get_document("mirror").ok().and_then(
                |doc| match mongodb::bson::from_document::<MirrorConfig>(doc.clone()) {
                    Ok(mirror) if !mirror.url.is_empty() => Some(mirror),
                    Ok(_) => None,
                    Err(e) => {
                        warn!("Failed to parse mirror config for {owner}/{repo}: {e}");
                        None
                    }
                },
            );
        // Старые документы зеркал не содержат поля: для них Issues выключены.
        let issues_enabled = issues_enabled_from_document(&document, mirror.is_some());
        let fork_of =
            document.get_document("fork_of").ok().and_then(
                |doc| match mongodb::bson::from_document::<ForkOrigin>(doc.clone()) {
                    Ok(origin) if !origin.owner.is_empty() && !origin.repo.is_empty() => {
                        Some(origin)
                    }
                    Ok(_) => None,
                    Err(e) => {
                        warn!("Failed to parse fork origin for {owner}/{repo}: {e}");
                        None
                    }
                },
            );

        Ok(RepositoryMetadata {
            visibility,
            collaborators,
            mirror,
            issues_enabled,
            fork_of,
        })
    }

    /// Установить видимость репозитория.
    pub async fn set_visibility(
        &self,
        owner: &str,
        repo: &str,
        visibility: Visibility,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! {
                    "$set": { "visibility": visibility.as_str() },
                    "$setOnInsert": { "owner": owner, "repo": repo, "collaborators": [] }
                },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    /// Сохранить настройки зеркала (не трогая состояние последней синхронизации,
    /// которое вызывающий код передаёт в `mirror` как есть).
    pub async fn set_mirror(
        &self,
        owner: &str,
        repo: &str,
        mirror: &MirrorConfig,
    ) -> anyhow::Result<()> {
        let mirror_document = mongodb::bson::to_document(mirror)?;
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! {
                    "$set": { "mirror": mirror_document },
                    "$setOnInsert": {
                        "owner": owner,
                        "repo": repo,
                        "visibility": Visibility::Public.as_str(),
                        "collaborators": []
                    }
                },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    /// Включить или выключить раздел Issues для репозитория.
    pub async fn set_issues_enabled(
        &self,
        owner: &str,
        repo: &str,
        enabled: bool,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! {
                    "$set": { "issues_enabled": enabled },
                    "$setOnInsert": {
                        "owner": owner,
                        "repo": repo,
                        "visibility": Visibility::Public.as_str(),
                        "collaborators": []
                    }
                },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    /// Сохранить метаданные созданного форка. Видимость наследуется от
    /// upstream, остальные настройки начинаются с значений обычного репозитория.
    pub async fn set_fork_metadata(
        &self,
        owner: &str,
        repo: &str,
        visibility: Visibility,
        fork_of: &ForkOrigin,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! {
                    "$set": {
                        "visibility": visibility.as_str(),
                        "fork_of": {
                            "owner": &fork_of.owner,
                            "repo": &fork_of.repo,
                        }
                    },
                    "$setOnInsert": {
                        "owner": owner,
                        "repo": repo,
                        "collaborators": [],
                        "issues_enabled": true
                    }
                },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    /// Список форков репозитория (владелец и имя каждого).
    pub async fn list_forks(
        &self,
        owner: &str,
        repo: &str,
    ) -> anyhow::Result<Vec<(String, String)>> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        let mut cursor = collection
            .find(doc! { "fork_of.owner": owner, "fork_of.repo": repo })
            .projection(doc! { "owner": 1, "repo": 1, "_id": 1 })
            .await?;
        let mut forks = Vec::new();
        while cursor.advance().await? {
            let document = cursor.deserialize_current()?;
            if let Some(pair) = repository_from_document(&document) {
                forks.push(pair);
            }
        }
        forks.sort();
        forks.dedup();
        Ok(forks)
    }

    /// Обновляет ссылки форков при переносе upstream-репозитория другому владельцу.
    pub async fn update_fork_origins(
        &self,
        old_owner: &str,
        repo: &str,
        new_owner: &str,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_many(
                doc! { "fork_of.owner": old_owner, "fork_of.repo": repo },
                doc! { "$set": { "fork_of.owner": new_owner } },
            )
            .await?;
        Ok(())
    }

    /// Отвязать прямые форки от удаляемого upstream-репозитория: они
    /// сохраняются как самостоятельные репозитории без `fork_of`.
    pub async fn detach_forks(&self, owner: &str, repo: &str) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_many(
                doc! { "fork_of.owner": owner, "fork_of.repo": repo },
                doc! { "$unset": { "fork_of": "" } },
            )
            .await?;
        Ok(())
    }

    /// Удалить документ метаданных (при удалении репозитория).
    pub async fn delete_metadata(&self, owner: &str, repo: &str) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .delete_one(doc! { "_id": Self::document_id(owner, repo) })
            .await?;
        Ok(())
    }

    /// Есть ли у репозитория документ метаданных (даже если это старый
    /// «осиротевший» документ без каталога).
    pub async fn has_metadata(&self, owner: &str, repo: &str) -> anyhow::Result<bool> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        Ok(collection
            .find_one(doc! { "_id": Self::document_id(owner, repo) })
            .await?
            .is_some())
    }

    /// Переносит метаданные репозитория на нового владельца.
    ///
    /// Сохраняет видимость, зеркало и прочие поля документа; из
    /// коллабораторов убираются прежний и новый владельцы.
    pub async fn transfer_repository(
        &self,
        owner: &str,
        repo: &str,
        new_owner: &str,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        let old_id = Self::document_id(owner, repo);
        let new_id = Self::document_id(new_owner, repo);
        let old_document = collection.find_one(doc! { "_id": &old_id }).await?;
        let new_document = transferred_metadata_document(old_document, owner, repo, new_owner);
        collection.insert_one(&new_document).await?;
        if let Err(error) = collection.delete_one(doc! { "_id": &old_id }).await {
            // Не оставляем дубликат метаданных, если удалить старый документ не вышло.
            let _ = collection.delete_one(doc! { "_id": &new_id }).await;
            return Err(error.into());
        }
        Ok(())
    }

    /// Удалить настройки зеркала.
    pub async fn remove_mirror(&self, owner: &str, repo: &str) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! { "$unset": { "mirror": "" } },
            )
            .await?;
        Ok(())
    }

    /// Записать результат последней попытки синхронизации.
    pub async fn update_mirror_status(
        &self,
        owner: &str,
        repo: &str,
        synced_at: i64,
        result: &str,
        error: Option<&str>,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! {
                    "_id": Self::document_id(owner, repo),
                    "mirror.url": { "$exists": true }
                },
                doc! {
                    "$set": {
                        "mirror.last_sync_at": synced_at,
                        "mirror.last_result": result,
                        "mirror.last_error": error
                    }
                },
            )
            .await?;
        Ok(())
    }

    /// Все включённые зеркала (для фонового планировщика).
    pub async fn list_enabled_mirrors(&self) -> anyhow::Result<Vec<MirrorEntry>> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        let mut cursor = collection
            .find(doc! {
                "mirror.enabled": true,
                "mirror.url": { "$nin": ["", null] }
            })
            .await?;
        let mut mirrors = Vec::new();
        while cursor.advance().await? {
            let document = cursor.deserialize_current()?;
            let Some(mirror_document) = document.get_document("mirror").ok() else {
                continue;
            };
            let mirror = match mongodb::bson::from_document::<MirrorConfig>(mirror_document.clone())
            {
                Ok(mirror) if !mirror.url.is_empty() => mirror,
                Ok(_) => continue,
                Err(e) => {
                    warn!("Failed to parse mirror config in repo_metadata: {e}");
                    continue;
                }
            };
            let Some((owner, repo)) = repository_from_document(&document) else {
                warn!(
                    "Mirror document has no owner/repo: {:?}",
                    document.get("_id")
                );
                continue;
            };
            mirrors.push(MirrorEntry {
                owner,
                repo,
                mirror,
            });
        }
        Ok(mirrors)
    }

    /// Проверить, имеет ли пользователь доступ к репозиторию (чтение).
    pub async fn can_access(
        &self,
        owner: &str,
        repo: &str,
        user: Option<&str>,
    ) -> anyhow::Result<bool> {
        let metadata = self.get_metadata(owner, repo).await?;
        Ok(self.metadata_access_allowed(&metadata, owner, user).await)
    }

    /// Настроено ли у репозитория зеркало (такие репозитории read-only).
    pub async fn is_mirror(&self, owner: &str, repo: &str) -> anyhow::Result<bool> {
        Ok(self.get_metadata(owner, repo).await?.mirror.is_some())
    }

    /// Добавить коллаборатора.
    pub async fn add_collaborator(
        &self,
        owner: &str,
        repo: &str,
        collaborator: &str,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! {
                    "$setOnInsert": {
                        "owner": owner,
                        "repo": repo,
                        "visibility": Visibility::Public.as_str()
                    },
                    "$addToSet": { "collaborators": collaborator }
                },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    /// Удалить коллаборатора.
    pub async fn remove_collaborator(
        &self,
        owner: &str,
        repo: &str,
        collaborator: &str,
    ) -> anyhow::Result<()> {
        let collection = crate::db::repo_metadata_collection(&self.db);
        collection
            .update_one(
                doc! { "_id": Self::document_id(owner, repo) },
                doc! { "$pull": { "collaborators": collaborator } },
            )
            .await?;
        Ok(())
    }

    /// Получить список коллабораторов.
    #[allow(dead_code)]
    pub async fn get_collaborators(&self, owner: &str, repo: &str) -> anyhow::Result<Vec<String>> {
        let metadata = self.get_metadata(owner, repo).await?;
        Ok(metadata.collaborators)
    }

    /// Однократно импортирует `.repo-config` из существующих репозиториев в MongoDB.
    /// Существующие документы в MongoDB не перезаписываются.
    pub async fn migrate_from_files(repos_base: &Path) -> anyhow::Result<()> {
        if !repos_base.is_dir() {
            return Ok(());
        }

        let db = crate::db::get();
        let collection = crate::db::repo_metadata_collection(&db);
        let mut migrated = 0_u64;

        let Ok(owners) = std::fs::read_dir(repos_base) else {
            return Ok(());
        };

        for owner_entry in owners.flatten() {
            let owner_path = owner_entry.path();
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
                let config_path = repo_path.join(".repo-config");
                let Ok(content) = std::fs::read_to_string(&config_path) else {
                    continue;
                };
                let metadata: RepositoryMetadata = match toml::from_str(&content) {
                    Ok(metadata) => metadata,
                    Err(e) => {
                        warn!("Failed to parse {}: {e}", config_path.display());
                        continue;
                    }
                };
                let repo = repo_entry.file_name().to_string_lossy().to_string();
                let id = Self::document_id(&owner, &repo);
                let result = collection
                    .update_one(
                        doc! { "_id": &id },
                        doc! {
                            "$setOnInsert": {
                                "owner": &owner,
                                "repo": &repo,
                                "visibility": metadata.visibility.as_str(),
                                "collaborators": &metadata.collaborators
                            }
                        },
                    )
                    .upsert(true)
                    .await?;

                if result.upserted_id.is_some() {
                    migrated += 1;
                }
            }
        }

        if migrated > 0 {
            info!(
                "Migrated {migrated} repository metadata record(s) from {} to MongoDB",
                repos_base.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(visibility: Visibility, collaborators: &[&str]) -> RepositoryMetadata {
        RepositoryMetadata {
            visibility,
            collaborators: collaborators.iter().map(ToString::to_string).collect(),
            mirror: None,
            issues_enabled: true,
            fork_of: None,
        }
    }

    #[test]
    fn visibility_roundtrip_and_unknown() {
        assert_eq!(Visibility::parse("public"), Some(Visibility::Public));
        assert_eq!(Visibility::parse("private"), Some(Visibility::Private));
        assert_eq!(Visibility::parse("secret"), None);
        assert_eq!(Visibility::Public.as_str(), "public");
        assert_eq!(Visibility::Private.as_str(), "private");
    }

    #[test]
    fn public_allows_anyone() {
        let meta = metadata(Visibility::Public, &[]);
        assert!(RepositoryMetadataManager::metadata_allows(
            &meta, "alice", None
        ));
        assert!(RepositoryMetadataManager::metadata_allows(
            &meta,
            "alice",
            Some("bob")
        ));
        assert!(RepositoryMetadataManager::metadata_allows(
            &meta,
            "alice",
            Some("alice")
        ));
    }

    #[test]
    fn private_allows_owner_and_collaborators_only() {
        let meta = metadata(Visibility::Private, &["bob"]);
        assert!(RepositoryMetadataManager::metadata_allows(
            &meta,
            "alice",
            Some("alice")
        ));
        assert!(RepositoryMetadataManager::metadata_allows(
            &meta,
            "alice",
            Some("bob")
        ));
        assert!(!RepositoryMetadataManager::metadata_allows(
            &meta,
            "alice",
            Some("eve")
        ));
        assert!(!RepositoryMetadataManager::metadata_allows(
            &meta, "alice", None
        ));
    }

    #[test]
    fn public_cannot_read_private_repositories() {
        let private = metadata(Visibility::Private, &[]);
        assert!(!RepositoryMetadataManager::metadata_allows(
            &private,
            "alice",
            Some("public")
        ));
        let private_with_collaborator = metadata(Visibility::Private, &["bob"]);
        assert!(!RepositoryMetadataManager::metadata_allows(
            &private_with_collaborator,
            "alice",
            Some("public")
        ));
        // Даже если в старых данных public оказался в collaborators, приватный репозиторий скрыт.
        let private_with_public = metadata(Visibility::Private, &["public"]);
        assert!(!RepositoryMetadataManager::metadata_allows(
            &private_with_public,
            "alice",
            Some("public")
        ));

        let public = metadata(Visibility::Public, &[]);
        assert!(RepositoryMetadataManager::metadata_allows(
            &public,
            "alice",
            Some("public")
        ));
    }

    #[test]
    fn organization_members_can_read_private_repositories() {
        let private = metadata(Visibility::Private, &[]);
        assert!(RepositoryMetadataManager::metadata_allows_with_membership(
            &private,
            "acme",
            Some("alice"),
            true
        ));
        assert!(!RepositoryMetadataManager::metadata_allows_with_membership(
            &private,
            "acme",
            Some("alice"),
            false
        ));
        assert!(!RepositoryMetadataManager::metadata_allows_with_membership(
            &private,
            "acme",
            Some("public"),
            true
        ));
    }

    #[test]
    fn document_id_is_owner_slash_repo() {
        assert_eq!(
            RepositoryMetadataManager::document_id("alice", "repo"),
            "alice/repo"
        );
    }

    #[test]
    fn transfer_document_preserves_settings_and_normalizes_collaborators() {
        let old = doc! {
            "_id": "alice/repo",
            "owner": "alice",
            "repo": "repo",
            "visibility": "private",
            "collaborators": ["alice", "bob", "carol"],
            "mirror": { "url": "https://example.com/repo", "enabled": true }
        };
        let document = transferred_metadata_document(Some(old), "alice", "repo", "bob");
        assert_eq!(document.get_str("_id").unwrap(), "bob/repo");
        assert_eq!(document.get_str("owner").unwrap(), "bob");
        assert_eq!(document.get_str("repo").unwrap(), "repo");
        assert_eq!(document.get_str("visibility").unwrap(), "private");
        assert_eq!(
            document
                .get_array("collaborators")
                .unwrap()
                .iter()
                .filter_map(|value| value.as_str())
                .collect::<Vec<_>>(),
            vec!["carol"]
        );
        assert_eq!(
            document
                .get_document("mirror")
                .unwrap()
                .get_str("url")
                .unwrap(),
            "https://example.com/repo"
        );

        let fork = doc! {
            "_id": "bob/repo",
            "owner": "bob",
            "repo": "repo",
            "fork_of": { "owner": "alice", "repo": "upstream" },
        };
        let document = transferred_metadata_document(Some(fork), "bob", "repo", "carol");
        assert_eq!(
            document
                .get_document("fork_of")
                .unwrap()
                .get_str("owner")
                .unwrap(),
            "alice"
        );
        assert_eq!(
            document
                .get_document("fork_of")
                .unwrap()
                .get_str("repo")
                .unwrap(),
            "upstream"
        );

        let fresh = transferred_metadata_document(None, "alice", "new-repo", "bob");
        assert_eq!(fresh.get_str("_id").unwrap(), "bob/new-repo");
        assert_eq!(fresh.get_str("owner").unwrap(), "bob");
        assert_eq!(fresh.get_str("visibility").unwrap(), "public");
        assert_eq!(fresh.get_array("collaborators").unwrap().as_slice(), []);
    }

    #[test]
    fn fork_origin_roundtrips_through_metadata_document() {
        let metadata = RepositoryMetadata {
            fork_of: Some(ForkOrigin {
                owner: "alice".to_string(),
                repo: "upstream".to_string(),
            }),
            ..RepositoryMetadata::default()
        };
        let document = mongodb::bson::to_document(&metadata).unwrap();
        let parsed: RepositoryMetadata = mongodb::bson::from_document(document).unwrap();
        assert_eq!(
            parsed.fork_of,
            Some(ForkOrigin {
                owner: "alice".to_string(),
                repo: "upstream".to_string(),
            })
        );
    }

    #[test]
    fn issues_enabled_defaults_true_for_regular_and_false_for_mirrors() {
        let default = RepositoryMetadata::default();
        assert!(default.issues_enabled);
        let from_toml: RepositoryMetadata =
            toml::from_str("visibility = \"public\"\ncollaborators = []\n").unwrap();
        assert!(from_toml.issues_enabled);
        let from_toml_disabled: RepositoryMetadata =
            toml::from_str("visibility = \"public\"\ncollaborators = []\nissues_enabled = false\n")
                .unwrap();
        assert!(!from_toml_disabled.issues_enabled);

        let legacy = doc! { "_id": "alice/repo" };
        assert!(issues_enabled_from_document(&legacy, false));
        assert!(!issues_enabled_from_document(&legacy, true));
        let explicit = doc! { "issues_enabled": true };
        assert!(issues_enabled_from_document(&explicit, true));
        let disabled = doc! { "issues_enabled": false };
        assert!(!issues_enabled_from_document(&disabled, false));
    }
}
