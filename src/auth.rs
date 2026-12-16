use argon2::{Argon2, PasswordHasher, PasswordVerifier, password_hash::phc::PasswordHash};
use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use mongodb::Database;
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::LazyLock};
use tracing::{debug, info, warn};

/// Структура пользователя, хранящаяся в отдельном JSON-файле.
/// Теперь дополнительно хранит список разрешённых SSH-ключей.
#[derive(Debug, Deserialize, Serialize)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    /// Список публичных SSH-ключей в формате OpenSSH (например "ssh-ed25519 AAAA...")
    #[serde(default)]
    pub public_keys: Vec<String>,
    /// Список публичных GPG-ключей в ASCII-armored формате.
    #[serde(default)]
    pub gpg_keys: Vec<String>,
    /// Администратор может управлять всеми пользователями и репозиториями.
    #[serde(default)]
    pub is_admin: bool,
}
/// Валидный argon2-хэш от произвольного пароля, используется только
/// чтобы выравнять время ответа, когда пользователь не найден.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    Argon2::default()
        .hash_password(b"dummy-password-for-timing-safety")
        .expect("dummy hash generation must not fail")
        .to_string()
});

impl User {
    /// Загружает пользователя из коллекции `users` в MongoDB.
    pub async fn load(db: &Database, username: &str) -> anyhow::Result<Option<Self>> {
        let collection = crate::db::users_collection(db);
        let document = collection
            .find_one(mongodb::bson::doc! { "_id": username })
            .await?;

        document
            .map(|doc| mongodb::bson::from_document::<Self>(doc).map_err(Into::into))
            .transpose()
    }

    /// Создаёт нового пользователя в MongoDB с Argon2-хешем пароля.
    pub async fn create(db: &Database, username: &str, password: &str) -> anyhow::Result<Self> {
        Self::create_with_role(db, username, password, false).await
    }

    /// Создаёт пользователя с явно заданным флагом администратора.
    pub async fn create_with_role(
        db: &Database,
        username: &str,
        password: &str,
        is_admin: bool,
    ) -> anyhow::Result<Self> {
        let password_hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to hash password: {e}"))?
            .to_string();
        let user = Self {
            username: username.to_string(),
            password_hash,
            public_keys: Vec::new(),
            gpg_keys: Vec::new(),
            is_admin,
        };

        let mut document = mongodb::bson::to_document(&user)?;
        document.insert("_id", username);
        crate::db::users_collection(db).insert_one(document).await?;

        Ok(user)
    }

    /// Загружает всех пользователей (для админ-панели).
    pub async fn list_all(db: &Database) -> anyhow::Result<Vec<Self>> {
        let collection = crate::db::users_collection(db);
        let mut cursor = collection.find(mongodb::bson::doc! {}).await?;
        let mut users = Vec::new();
        while cursor.advance().await? {
            users.push(mongodb::bson::from_document::<Self>(
                cursor.deserialize_current()?,
            )?);
        }
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(users)
    }

    /// Сбрасывает пароль существующего пользователя.
    pub async fn set_password(db: &Database, username: &str, password: &str) -> anyhow::Result<()> {
        let password_hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to hash password: {e}"))?
            .to_string();
        let result = crate::db::users_collection(db)
            .update_one(
                mongodb::bson::doc! { "_id": username },
                mongodb::bson::doc! { "$set": { "password_hash": password_hash } },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("User '{username}' not found");
        }
        Ok(())
    }

    /// Назначает или снимает флаг администратора.
    pub async fn set_admin(db: &Database, username: &str, is_admin: bool) -> anyhow::Result<()> {
        let result = crate::db::users_collection(db)
            .update_one(
                mongodb::bson::doc! { "_id": username },
                mongodb::bson::doc! { "$set": { "is_admin": is_admin } },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("User '{username}' not found");
        }
        Ok(())
    }

    /// Добавляет публичный SSH-ключ пользователю.
    pub async fn add_public_key(
        db: &Database,
        username: &str,
        public_key: &str,
    ) -> anyhow::Result<()> {
        let result = crate::db::users_collection(db)
            .update_one(
                mongodb::bson::doc! { "_id": username },
                mongodb::bson::doc! { "$addToSet": { "public_keys": public_key } },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("User '{username}' not found");
        }
        Ok(())
    }

    /// Удаляет публичный SSH-ключ пользователя.
    pub async fn remove_public_key(
        db: &Database,
        username: &str,
        public_key: &str,
    ) -> anyhow::Result<()> {
        let result = crate::db::users_collection(db)
            .update_one(
                mongodb::bson::doc! { "_id": username },
                mongodb::bson::doc! { "$pull": { "public_keys": public_key } },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("User '{username}' not found");
        }
        Ok(())
    }

    /// Добавляет публичный GPG-ключ. Возвращает `false`, если ключ с тем же
    /// fingerprint уже сохранён у пользователя.
    pub async fn add_gpg_key(
        db: &Database,
        username: &str,
        armored_key: &str,
    ) -> anyhow::Result<bool> {
        let Some(user) = Self::load(db, username).await? else {
            anyhow::bail!("User '{username}' not found");
        };
        let new_fingerprint = crate::gpg::parse_public_key(armored_key)
            .map_err(anyhow::Error::msg)?
            .info
            .fingerprint_hex;
        let already_exists = user.gpg_keys.iter().any(|stored| {
            crate::gpg::parse_public_key(stored)
                .is_ok_and(|parsed| parsed.info.fingerprint_hex == new_fingerprint)
        });
        if already_exists {
            return Ok(false);
        }
        let result = crate::db::users_collection(db)
            .update_one(
                mongodb::bson::doc! { "_id": username },
                mongodb::bson::doc! { "$addToSet": { "gpg_keys": armored_key } },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("User '{username}' not found");
        }
        Ok(true)
    }

    /// Удаляет GPG-ключ пользователя по fingerprint (нижний регистр без пробелов).
    /// Возвращает `false`, если ключ не найден.
    pub async fn remove_gpg_key(
        db: &Database,
        username: &str,
        fingerprint_hex: &str,
    ) -> anyhow::Result<bool> {
        let Some(user) = Self::load(db, username).await? else {
            anyhow::bail!("User '{username}' not found");
        };
        let target = fingerprint_hex.trim().to_ascii_lowercase();
        let Some(stored) = user.gpg_keys.into_iter().find(|stored| {
            crate::gpg::parse_public_key(stored)
                .is_ok_and(|parsed| parsed.info.fingerprint_hex == target)
        }) else {
            return Ok(false);
        };
        let result = crate::db::users_collection(db)
            .update_one(
                mongodb::bson::doc! { "_id": username },
                mongodb::bson::doc! { "$pull": { "gpg_keys": stored } },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("User '{username}' not found");
        }
        Ok(true)
    }

    /// Проверяет, является ли пользователь администратором.
    pub async fn is_admin_user(db: &Database, username: &str) -> bool {
        matches!(
            Self::load(db, username).await,
            Ok(Some(user)) if user.is_admin
        )
    }

    /// Создаёт администратора из `[admin]` в config.toml, если его ещё нет.
    ///
    /// Пароль применяется только при создании: смена пароля через веб
    /// не откатывается при следующем запуске.
    pub async fn ensure_admin(config: &crate::config::AdminConfig) -> anyhow::Result<()> {
        if config.username.is_empty() || config.password.is_empty() {
            return Ok(());
        }
        if !crate::validate::is_valid_username(&config.username) {
            anyhow::bail!(
                "Invalid [admin] username '{}': expected 1-64 chars of letters, digits, '-', '_' or '.'",
                config.username
            );
        }

        let db = crate::db::get();
        if let Some(user) = Self::load(&db, &config.username).await? {
            if !user.is_admin {
                Self::set_admin(&db, &config.username, true).await?;
                info!(
                    "Granted administrator rights to existing user '{}'",
                    config.username
                );
            }
        } else {
            Self::create_with_role(&db, &config.username, &config.password, true).await?;
            info!("Created admin account '{}' from config", config.username);
        }
        Ok(())
    }

    /// Однократно импортирует пользователей из старых JSON-файлов в MongoDB.
    /// Существующие документы в MongoDB не перезаписываются.
    pub async fn migrate_from_dir(dir: &Path) -> anyhow::Result<()> {
        if !dir.is_dir() {
            return Ok(());
        }

        let db = crate::db::get();
        let collection = crate::db::users_collection(&db);
        let mut migrated = 0_u64;

        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }

            let content = std::fs::read_to_string(&path)?;
            let user: Self = match serde_json::from_str(&content) {
                Ok(user) => user,
                Err(e) => {
                    warn!("Failed to parse user file {}: {e}", path.display());
                    continue;
                }
            };

            let document = match mongodb::bson::to_document(&user) {
                Ok(doc) => doc,
                Err(e) => {
                    warn!("Failed to serialize user '{}': {e}", user.username);
                    continue;
                }
            };

            let result = collection
                .update_one(
                    mongodb::bson::doc! { "_id": &user.username },
                    mongodb::bson::doc! { "$setOnInsert": document },
                )
                .upsert(true)
                .await?;

            if result.upserted_id.is_some() {
                migrated += 1;
            }
        }

        if migrated > 0 {
            info!(
                "Migrated {migrated} user(s) from {} to MongoDB",
                dir.display()
            );
        }
        Ok(())
    }

    /// Проверяет пароль с помощью Argon2.
    ///
    /// Принимает `Option<&Self>`, а не `&self`, чтобы даже при отсутствующем
    /// пользователе выполнялась полноценная Argon2-верификация против
    /// фиктивного хэша — это не позволяет злоумышленнику отличить
    /// "юзера нет" от "пароль неверный" по времени ответа.
    pub fn verify_password(user: Option<&Self>, password: &str) -> bool {
        let hash_str = match user {
            Some(u) => &u.password_hash,
            None => &DUMMY_HASH,
        };

        let parsed_hash = match PasswordHash::new(hash_str) {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to parse password hash: {e}");
                return false;
            }
        };

        let result = Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok();

        // если юзера не было — всегда false, даже если бы фиктивный хэш
        // случайно совпал с введённым паролем
        user.is_some() && result
    }

    pub(crate) fn verify_public_key(&self, public_key: &russh::keys::PublicKey) -> bool {
        let incoming = match public_key.to_openssh() {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    "Failed to convert SSH public key to OpenSSH format for user '{}': {}",
                    self.username, e
                );
                return false;
            }
        };

        info!(
            "Incoming SSH key for user '{}': {}",
            self.username,
            incoming.trim()
        );

        let incoming_norm = normalize_public_key(&incoming);

        if self.public_keys.is_empty() {
            info!(
                "User '{}' has no authorized SSH keys configured",
                self.username
            );
        } else {
            info!(
                "User '{}' has {} authorized SSH key(s)",
                self.username,
                self.public_keys.len()
            );
            for stored in &self.public_keys {
                debug!("Stored key for user '{}': {}", self.username, stored.trim());
            }
        }

        let result = self.public_keys.iter().any(|stored| {
            let stored_norm = normalize_public_key(stored);
            match (stored_norm, incoming_norm) {
                (Some((t1, d1)), Some((t2, d2))) => t1 == t2 && d1 == d2,
                _ => false,
            }
        });

        if result {
            info!("SSH public key accepted for user '{}'", self.username);
        } else {
            warn!(
                "SSH public key rejected for user '{}': no matching key found",
                self.username
            );
        }

        result
    }
}

/// Данные, извлеченные из заголовка Basic Auth
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

/// Разбирает значение заголовка `Authorization` с Basic-схемой.
///
/// Чистая функция без зависимостей от Axum — удобна для тестов и фаззинга.
#[must_use]
pub fn parse_basic_auth(header: &str) -> Option<(String, String)> {
    let base64_credentials = header.strip_prefix("Basic ")?;
    let decoded = Engine::decode(&BASE64_STANDARD, base64_credentials).ok()?;
    let credentials = String::from_utf8(decoded).ok()?;

    let (username, password) = credentials.split_once(':').unwrap_or((&credentials, ""));
    if username.is_empty() {
        return None;
    }

    Some((username.to_string(), password.to_string()))
}

/// Кастомный экстрактор Axum для Basic Authentication
impl<S> FromRequestParts<S> for BasicAuth
where
    S: Send + Sync,
{
    type Rejection = Response;

    #[allow(clippy::unused_async_trait_impl)]
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok());

        let Some(auth_header) = auth_header else {
            return Err(unauthorized_response());
        };

        let Some((username, password)) = parse_basic_auth(auth_header) else {
            return Err(unauthorized_response());
        };

        Ok(Self { username, password })
    }
}

/// Формирует стандартный ответ 401 для Git-клиентов
#[must_use]
pub fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            "Basic realm=\"Git Server\"",
        )],
        "Unauthorized",
    )
        .into_response()
}
/// Нормализует строку ключа: возвращает кортеж (`тип_ключа`, `base64_данные`)
fn normalize_public_key(s: &str) -> Option<(&str, &str)> {
    let mut parts = s.split_whitespace();
    let key_type = parts.next()?;
    let key_data = parts.next()?;
    Some((key_type, key_data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(credentials: &str) -> String {
        format!("Basic {}", BASE64_STANDARD.encode(credentials))
    }

    #[test]
    fn parse_basic_auth_valid() {
        let header = basic("alice:p@ss:word");
        assert_eq!(
            parse_basic_auth(&header),
            Some(("alice".to_string(), "p@ss:word".to_string()))
        );
    }

    #[test]
    fn parse_basic_auth_allows_empty_password() {
        let header = basic("alice:");
        assert_eq!(
            parse_basic_auth(&header),
            Some(("alice".to_string(), String::new()))
        );
        let header = basic("alice");
        assert_eq!(
            parse_basic_auth(&header),
            Some(("alice".to_string(), String::new()))
        );
    }

    #[test]
    fn parse_basic_auth_rejects_invalid() {
        let empty_user = basic(":secret");
        for header in [
            "",
            "Bearer abc",
            "Basic",
            "Basic ",
            "Basic !!!",
            "Basic /w==", // невалидный UTF-8
            empty_user.as_str(),
        ] {
            assert!(parse_basic_auth(header).is_none(), "{header:?}");
        }
    }

    #[test]
    fn normalize_public_key_extracts_type_and_data() {
        assert_eq!(
            normalize_public_key("ssh-ed25519 AAAA comment"),
            Some(("ssh-ed25519", "AAAA"))
        );
        assert_eq!(normalize_public_key(""), None);
        assert_eq!(normalize_public_key("only-type"), None);
    }

    #[test]
    fn verify_password_rejects_missing_user_and_wrong_password() {
        assert!(!User::verify_password(None, "anything"));

        let user = User {
            username: "alice".to_string(),
            password_hash: Argon2::default()
                .hash_password(b"correct-password")
                .unwrap()
                .to_string(),
            public_keys: Vec::new(),
            gpg_keys: Vec::new(),
            is_admin: false,
        };
        assert!(User::verify_password(Some(&user), "correct-password"));
        assert!(!User::verify_password(Some(&user), "wrong-password"));
    }
}
