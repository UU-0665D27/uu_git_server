use mongodb::{
    Database,
    bson::{Bson, Document, doc},
};
use serde::{Deserialize, Serialize};
use tracing::warn;

const ORGANIZATIONS_COLLECTION: &str = "organizations";

/// Тип владельца репозитория в едином пространстве имён.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    User,
    Organization,
}

pub const MAX_DISPLAY_NAME_CHARS: usize = 100;
pub const MAX_DESCRIPTION_CHARS: usize = 2_000;
pub const MAX_AVATAR_URL_CHARS: usize = 500;

/// Роль участника организации.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrgRole {
    Owner,
    Admin,
    Member,
}

impl OrgRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Owner => "владелец",
            Self::Admin => "администратор",
            Self::Member => "участник",
        }
    }

    #[must_use]
    pub const fn can_manage_organization(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Участник организации с ролью.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationMember {
    pub username: String,
    pub role: OrgRole,
}

/// Организация-владелец репозиториев.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Organization {
    pub name: String,
    /// Основной владелец организации (обновляется при передаче организации).
    pub owner: String,
    pub display_name: String,
    pub description: String,
    pub avatar_url: Option<String>,
    pub members: Vec<OrganizationMember>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Organization {
    #[must_use]
    pub fn role_of(&self, username: &str) -> Option<OrgRole> {
        self.members
            .iter()
            .find(|member| member.username == username)
            .map(|member| member.role)
    }

    #[must_use]
    pub fn is_member(&self, username: &str) -> bool {
        username != "public" && self.role_of(username).is_some()
    }

    #[must_use]
    pub fn owner_count(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.role == OrgRole::Owner)
            .count()
    }

    /// Может ли пользователь управлять настройками организации и репозиториев.
    #[must_use]
    pub fn can_manage(&self, username: &str, is_site_admin: bool) -> bool {
        if is_site_admin {
            return true;
        }
        self.role_of(username)
            .is_some_and(OrgRole::can_manage_organization)
    }

    /// Может ли пользователь удалить организацию.
    #[must_use]
    pub fn can_delete(&self, username: &str, is_site_admin: bool) -> bool {
        is_site_admin || self.role_of(username) == Some(OrgRole::Owner)
    }

    /// Может ли пользователь пушить в репозитории организации.
    #[must_use]
    pub fn can_push(&self, username: &str) -> bool {
        self.is_member(username)
    }

    /// Может ли пользователь редактировать issue/комментарии репозитория организации.
    #[must_use]
    pub fn is_repository_staff(&self, username: &str) -> bool {
        self.is_member(username)
    }

    /// Может ли пользователь добавить участника с ролью `new_role`.
    #[must_use]
    pub fn can_add_member(&self, actor: &str, is_site_admin: bool, new_role: OrgRole) -> bool {
        if is_site_admin {
            return true;
        }
        match self.role_of(actor) {
            Some(OrgRole::Owner) => true,
            Some(OrgRole::Admin) => new_role != OrgRole::Owner,
            _ => false,
        }
    }

    /// Может ли пользователь изменить роль участника.
    #[must_use]
    pub fn can_change_member_role(
        &self,
        actor: &str,
        is_site_admin: bool,
        target_role: OrgRole,
        new_role: OrgRole,
    ) -> bool {
        if is_site_admin || self.role_of(actor) == Some(OrgRole::Owner) {
            return true;
        }
        match self.role_of(actor) {
            Some(OrgRole::Admin) => target_role != OrgRole::Owner && new_role != OrgRole::Owner,
            _ => false,
        }
    }

    /// Может ли пользователь удалить участника (без проверки «последний владелец»).
    #[must_use]
    pub fn can_remove_member(
        &self,
        actor: &str,
        is_site_admin: bool,
        target_role: OrgRole,
    ) -> bool {
        if is_site_admin || self.role_of(actor) == Some(OrgRole::Owner) {
            return true;
        }
        match self.role_of(actor) {
            Some(OrgRole::Admin) => target_role != OrgRole::Owner,
            _ => false,
        }
    }
}

/// Проверяет имя организации (совпадает с синтаксисом имён владельцев).
///
/// # Errors
///
/// Возвращает текст ошибки для пользователя.
pub fn validate_organization_name(raw: &str) -> Result<String, &'static str> {
    let name = raw.trim().to_ascii_lowercase();
    if name == "public" {
        return Err("Имя 'public' зарезервировано");
    }
    if !crate::validate::is_valid_username(&name) {
        return Err(
            "Имя организации должно быть от 1 до 64 символов и содержать только латинские буквы, цифры, '-', '_' и '.', не начинаясь и не заканчиваясь точкой",
        );
    }
    Ok(name)
}

/// Проверяет отображаемое название организации.
///
/// # Errors
///
/// Возвращает текст ошибки при превышении лимита или управляющих символах.
pub fn validate_display_name(raw: &str, fallback: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(fallback.to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Название должно быть одной строкой");
    }
    if trimmed.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err("Название слишком длинное (максимум 100 символов)");
    }
    Ok(trimmed.to_string())
}

/// Проверяет описание организации.
///
/// # Errors
///
/// Возвращает текст ошибки при превышении лимита.
pub fn validate_description(raw: &str) -> Result<String, &'static str> {
    if raw.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err("Описание слишком длинное (максимум 2000 символов)");
    }
    Ok(raw.trim().to_string())
}

/// Проверяет URL аватара (пустая строка означает отсутствие аватара).
///
/// # Errors
///
/// Возвращает текст ошибки для некорректного URL.
pub fn validate_avatar_url(raw: &str) -> Result<Option<String>, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Ok(None);
    }
    if url.chars().count() > MAX_AVATAR_URL_CHARS {
        return Err("URL аватара слишком длинный (максимум 500 символов)".to_string());
    }
    if url.chars().any(char::is_whitespace) {
        return Err("URL аватара не должен содержать пробелов".to_string());
    }
    let parsed =
        gix::url::parse(url).map_err(|e| format!("Не удалось разобрать URL аватара: {e}"))?;
    if !matches!(
        parsed.scheme,
        gix::url::Scheme::Http | gix::url::Scheme::Https
    ) {
        return Err("URL аватара должен начинаться с http:// или https://".to_string());
    }
    if parsed.host.as_deref().is_none_or(str::is_empty) {
        return Err("В URL аватара отсутствует хост".to_string());
    }
    Ok(Some(url.to_string()))
}

fn member_from_document(document: &Document) -> anyhow::Result<OrganizationMember> {
    let username = document
        .get_str("username")
        .map_err(|_| anyhow::anyhow!("Organization member has invalid 'username' field"))?
        .to_string();
    let role_raw = document
        .get_str("role")
        .map_err(|_| anyhow::anyhow!("Organization member has invalid 'role' field"))?;
    let role = OrgRole::parse(role_raw)
        .ok_or_else(|| anyhow::anyhow!("Organization member has unknown role '{role_raw}'"))?;
    Ok(OrganizationMember { username, role })
}

fn organization_from_document(document: &Document) -> anyhow::Result<Organization> {
    let name = document
        .get_str("name")
        .or_else(|_| document.get_str("_id"))
        .map_err(|_| anyhow::anyhow!("Organization document has no name"))?
        .to_string();
    let members_placeholder = document.get_array("members").ok();
    let owner = document
        .get_str("owner")
        .ok()
        .map(ToOwned::to_owned)
        .or_else(|| {
            members_placeholder.and_then(|items| {
                items.iter().find_map(|item| {
                    let member = item.as_document()?;
                    (member.get_str("role").ok()? == "owner")
                        .then(|| member.get_str("username").ok().map(ToOwned::to_owned))
                        .flatten()
                })
            })
        })
        .unwrap_or_else(|| name.clone());
    let display_name = document
        .get_str("display_name")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or(&name)
        .to_string();
    let description = document
        .get_str("description")
        .unwrap_or_default()
        .to_string();
    let avatar_url = document
        .get_str("avatar_url")
        .ok()
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let mut members = Vec::new();
    if let Ok(items) = document.get_array("members") {
        for item in items {
            let Bson::Document(member_doc) = item else {
                return Err(anyhow::anyhow!("Organization member is not a document"));
            };
            members.push(member_from_document(member_doc)?);
        }
    }
    Ok(Organization {
        name,
        owner,
        display_name,
        description,
        avatar_url,
        members,
        created_at: document.get_i64("created_at").unwrap_or(0),
        updated_at: document.get_i64("updated_at").unwrap_or(0),
    })
}

/// Хранилище организаций в MongoDB.
pub struct OrganizationManager {
    db: Database,
}

impl OrganizationManager {
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    fn collection(&self) -> mongodb::Collection<Document> {
        self.db.collection(ORGANIZATIONS_COLLECTION)
    }

    /// Загружает организацию по имени.
    pub async fn load(&self, name: &str) -> anyhow::Result<Option<Organization>> {
        let document = self.collection().find_one(doc! { "_id": name }).await?;
        document
            .as_ref()
            .map(organization_from_document)
            .transpose()
    }

    /// Все организации, отсортированные по имени.
    pub async fn list_all(&self) -> anyhow::Result<Vec<Organization>> {
        let mut cursor = self.collection().find(doc! {}).await?;
        let mut organizations = Vec::new();
        while cursor.advance().await? {
            let document = cursor.deserialize_current()?;
            match organization_from_document(&document) {
                Ok(organization) => organizations.push(organization),
                Err(e) => warn!("Skipping unreadable organization document: {e}"),
            }
        }
        organizations.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(organizations)
    }

    /// Организации, в которых состоит пользователь.
    pub async fn list_for_user(&self, username: &str) -> anyhow::Result<Vec<Organization>> {
        Ok(self
            .list_all()
            .await?
            .into_iter()
            .filter(|organization| organization.is_member(username))
            .collect())
    }

    /// Создаёт организацию; создатель становится её владельцем.
    pub async fn create(
        &self,
        name: &str,
        display_name: &str,
        description: &str,
        avatar_url: Option<&str>,
        creator: &str,
        now: i64,
    ) -> anyhow::Result<Organization> {
        if let Some(conflict) = find_owner_conflict(&self.db, name).await? {
            anyhow::bail!("{}", conflict.message());
        }
        let organization = Organization {
            name: name.to_string(),
            owner: creator.to_string(),
            display_name: display_name.to_string(),
            description: description.to_string(),
            avatar_url: avatar_url.map(ToOwned::to_owned),
            members: vec![OrganizationMember {
                username: creator.to_string(),
                role: OrgRole::Owner,
            }],
            created_at: now,
            updated_at: now,
        };
        let mut document = doc! {
            "_id": &organization.name,
            "name": &organization.name,
            "owner": creator,
            "display_name": &organization.display_name,
            "description": &organization.description,
            "members": [{
                "username": creator,
                "role": OrgRole::Owner.as_str(),
            }],
            "created_at": now,
            "updated_at": now,
        };
        if let Some(avatar_url) = &organization.avatar_url {
            document.insert("avatar_url", avatar_url);
        }
        self.collection().insert_one(document).await?;
        Ok(organization)
    }

    /// Обновляет профиль организации (название, описание, аватар).
    pub async fn update_profile(
        &self,
        name: &str,
        display_name: &str,
        description: &str,
        avatar_url: Option<&str>,
        now: i64,
    ) -> anyhow::Result<()> {
        let mut set = doc! {
            "display_name": display_name,
            "description": description,
            "updated_at": now,
        };
        if let Some(avatar_url) = avatar_url {
            set.insert("avatar_url", avatar_url);
        }
        let update = if avatar_url.is_some() {
            doc! { "$set": set }
        } else {
            doc! {
                "$set": set,
                "$unset": { "avatar_url": "" }
            }
        };
        let result = self
            .collection()
            .update_one(doc! { "_id": name }, update)
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("Organization '{name}' not found");
        }
        Ok(())
    }

    /// Добавляет участника с ролью.
    pub async fn add_member(
        &self,
        name: &str,
        username: &str,
        role: OrgRole,
        now: i64,
    ) -> anyhow::Result<()> {
        let result = self
            .collection()
            .update_one(
                doc! {
                    "_id": name,
                    "members.username": { "$ne": username }
                },
                doc! {
                    "$push": { "members": { "username": username, "role": role.as_str() } },
                    "$set": { "updated_at": now }
                },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("Участник уже состоит в организации или организация не найдена");
        }
        Ok(())
    }

    /// Меняет роль участника, не позволяя остаться без владельца.
    pub async fn set_member_role(
        &self,
        name: &str,
        username: &str,
        role: OrgRole,
        now: i64,
    ) -> anyhow::Result<()> {
        let Some(organization) = self.load(name).await? else {
            anyhow::bail!("Организация не найдена");
        };
        let target_role = organization
            .role_of(username)
            .ok_or_else(|| anyhow::anyhow!("Участник не найден"))?;
        if target_role == OrgRole::Owner
            && role != OrgRole::Owner
            && organization.owner_count() <= 1
        {
            anyhow::bail!("Нельзя снять роль владельца с последнего владельца организации");
        }
        let result = self
            .collection()
            .update_one(
                doc! { "_id": name, "members.username": username },
                doc! {
                    "$set": { "members.$.role": role.as_str(), "updated_at": now }
                },
            )
            .await?;
        if result.matched_count == 0 {
            anyhow::bail!("Участник не найден");
        }
        Ok(())
    }

    /// Удаляет участника, не позволяя удалить последнего владельца.
    pub async fn remove_member(&self, name: &str, username: &str, now: i64) -> anyhow::Result<()> {
        let Some(organization) = self.load(name).await? else {
            anyhow::bail!("Организация не найдена");
        };
        let target_role = organization
            .role_of(username)
            .ok_or_else(|| anyhow::anyhow!("Участник не найден"))?;
        if target_role == OrgRole::Owner && organization.owner_count() <= 1 {
            anyhow::bail!("Нельзя удалить последнего владельца организации");
        }
        self.collection()
            .update_one(
                doc! { "_id": name },
                doc! {
                    "$pull": { "members": { "username": username } },
                    "$set": { "updated_at": now }
                },
            )
            .await?;
        Ok(())
    }

    /// Передаёт организацию пользователю `new_owner`: он становится её
    /// единственным владельцем, прежние владельцы понижаются до администраторов.
    pub async fn transfer_ownership(
        &self,
        name: &str,
        new_owner: &str,
        now: i64,
    ) -> anyhow::Result<()> {
        let Some(mut organization) = self.load(name).await? else {
            anyhow::bail!("Организация не найдена");
        };
        if !organization
            .members
            .iter()
            .any(|member| member.username == new_owner)
        {
            organization.members.push(OrganizationMember {
                username: new_owner.to_string(),
                role: OrgRole::Owner,
            });
        }
        for member in &mut organization.members {
            if member.username == new_owner {
                member.role = OrgRole::Owner;
            } else if member.role == OrgRole::Owner {
                member.role = OrgRole::Admin;
            }
        }
        let members: Vec<Document> = organization
            .members
            .iter()
            .map(|member| {
                doc! {
                    "username": &member.username,
                    "role": member.role.as_str(),
                }
            })
            .collect();
        self.collection()
            .update_one(
                doc! { "_id": name },
                doc! {
                    "$set": {
                        "owner": new_owner,
                        "members": members,
                        "updated_at": now,
                    }
                },
            )
            .await?;
        Ok(())
    }

    /// Удаляет документ организации.
    pub async fn delete(&self, name: &str) -> anyhow::Result<()> {
        self.collection().delete_one(doc! { "_id": name }).await?;
        Ok(())
    }
}

/// Строит документ участника организации (для тестов и отладки).
#[must_use]
pub fn member_document(username: &str, role: OrgRole) -> Document {
    doc! { "username": username, "role": role.as_str() }
}

/// Конфликт имени владельца репозитория.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerNameConflict {
    User,
    Organization,
}

impl OwnerNameConflict {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::User => "Имя уже занято пользователем",
            Self::Organization => "Имя уже занято организацией",
        }
    }
}

/// Проверяет (без учёта регистра), занято ли имя пользователем или организацией.
pub async fn find_owner_conflict(
    db: &Database,
    name: &str,
) -> anyhow::Result<Option<OwnerNameConflict>> {
    let users = crate::auth::User::list_all(db).await?;
    if users
        .iter()
        .any(|user| user.username.eq_ignore_ascii_case(name))
    {
        return Ok(Some(OwnerNameConflict::User));
    }
    let organizations = OrganizationManager::new(db.clone()).list_all().await?;
    if organizations
        .iter()
        .any(|organization| organization.name.eq_ignore_ascii_case(name))
    {
        return Ok(Some(OwnerNameConflict::Organization));
    }
    Ok(None)
}

/// Занято ли имя организацией (без учёта регистра).
pub async fn organization_name_taken(db: &Database, name: &str) -> anyhow::Result<bool> {
    Ok(OrganizationManager::new(db.clone())
        .list_all()
        .await?
        .iter()
        .any(|organization| organization.name.eq_ignore_ascii_case(name)))
}

/// Определяет тип существующего владельца репозитория.
///
/// # Errors
///
/// Возвращает ошибку базы данных.
pub async fn resolve_owner(db: &Database, name: &str) -> anyhow::Result<Option<OwnerKind>> {
    Ok(resolve_owner_name(db, name).await?.map(|(_, kind)| kind))
}

/// Находит существующего владельца и возвращает его каноническое имя.
///
/// Имена организаций хранятся в нижнем регистре, поэтому для них
/// выполняется поиск по имени, приведённому к нижнему регистру.
///
/// # Errors
///
/// Возвращает ошибку базы данных.
pub async fn resolve_owner_name(
    db: &Database,
    name: &str,
) -> anyhow::Result<Option<(String, OwnerKind)>> {
    if let Some(user) = crate::auth::User::load(db, name).await? {
        return Ok(Some((user.username, OwnerKind::User)));
    }
    let lowered = name.to_ascii_lowercase();
    if let Some(organization) = OrganizationManager::new(db.clone()).load(&lowered).await? {
        return Ok(Some((organization.name, OwnerKind::Organization)));
    }
    Ok(None)
}

/// Загружает организацию-владельца (если `owner` является организацией).
pub async fn organization_by_owner(db: &Database, owner: &str) -> Option<Organization> {
    match OrganizationManager::new(db.clone()).load(owner).await {
        Ok(organization) => organization,
        Err(error) => {
            warn!("Failed to load organization '{owner}': {error}");
            None
        }
    }
}

/// Роль пользователя в организации-владельце, если владелец — организация.
pub async fn member_role(db: &Database, owner: &str, username: &str) -> Option<OrgRole> {
    organization_by_owner(db, owner)
        .await
        .and_then(|organization| organization.role_of(username))
        .filter(|_| username != "public")
}

/// Состоит ли пользователь в организации-владельце.
pub async fn is_organization_member(db: &Database, owner: &str, username: &str) -> bool {
    member_role(db, owner, username).await.is_some()
}

/// Может ли пользователь управлять репозиториями владельца без учёта
/// администратора сайта: владелец-пользователь или owner/admin организации.
pub async fn is_owner_manager(db: &Database, owner: &str, username: &str) -> bool {
    if username == "public" {
        return false;
    }
    if username == owner {
        return true;
    }
    member_role(db, owner, username)
        .await
        .is_some_and(OrgRole::can_manage_organization)
}

/// Может ли пользователь пушить в репозиторий владельца:
/// владелец-пользователь или любой участник организации.
pub async fn can_push_to_owner(db: &Database, owner: &str, username: &str) -> bool {
    if username == "public" {
        return false;
    }
    if username == owner {
        return true;
    }
    is_organization_member(db, owner, username).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org_with_members(members: &[(&str, OrgRole)]) -> Organization {
        Organization {
            name: "acme".to_string(),
            owner: "alice".to_string(),
            display_name: "Acme".to_string(),
            description: String::new(),
            avatar_url: None,
            members: members
                .iter()
                .map(|(username, role)| OrganizationMember {
                    username: (*username).to_string(),
                    role: *role,
                })
                .collect(),
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn role_parse_and_labels() {
        assert_eq!(OrgRole::parse("owner"), Some(OrgRole::Owner));
        assert_eq!(OrgRole::parse(" admin "), Some(OrgRole::Admin));
        assert_eq!(OrgRole::parse("member"), Some(OrgRole::Member));
        assert_eq!(OrgRole::parse("root"), None);
        assert_eq!(OrgRole::Owner.as_str(), "owner");
        assert_eq!(OrgRole::Owner.label(), "владелец");
        assert!(OrgRole::Admin.can_manage_organization());
        assert!(!OrgRole::Member.can_manage_organization());
    }

    #[test]
    fn validates_organization_fields() {
        assert_eq!(validate_organization_name("acme").unwrap(), "acme");
        assert_eq!(validate_organization_name("  AcMe ").unwrap(), "acme");
        assert!(validate_organization_name("public").is_err());
        assert!(validate_organization_name("PUBLIC").is_err());
        assert!(validate_organization_name("").is_err());
        assert!(validate_organization_name("../x").is_err());

        assert_eq!(
            validate_display_name("  Acme Corp ", "acme").unwrap(),
            "Acme Corp"
        );
        assert_eq!(validate_display_name("  ", "acme").unwrap(), "acme");
        assert!(validate_display_name("a\nb", "acme").is_err());
        assert!(validate_display_name(&"x".repeat(101), "acme").is_err());

        assert_eq!(validate_description(" hello ").unwrap(), "hello");
        assert!(validate_description(&"x".repeat(2001)).is_err());

        assert_eq!(validate_avatar_url("  ").unwrap(), None);
        assert_eq!(
            validate_avatar_url(" https://example.com/a.png ").unwrap(),
            Some("https://example.com/a.png".to_string())
        );
        assert!(validate_avatar_url("javascript:alert(1)").is_err());
        assert!(validate_avatar_url("https://example.com/a b.png").is_err());
        assert!(validate_avatar_url("https:///no-host").is_err());
    }

    #[test]
    fn membership_and_push_permissions() {
        let org = org_with_members(&[
            ("alice", OrgRole::Owner),
            ("bob", OrgRole::Admin),
            ("carol", OrgRole::Member),
        ]);
        assert_eq!(org.role_of("alice"), Some(OrgRole::Owner));
        assert_eq!(org.role_of("dave"), None);
        assert!(org.is_member("bob"));
        assert!(!org.is_member("dave"));
        assert!(!org.is_member("public"));
        assert!(org.can_push("carol"));
        assert!(!org.can_push("dave"));
        assert!(org.can_push("alice"));
        assert_eq!(org.owner_count(), 1);
    }

    #[test]
    fn management_permissions_follow_roles() {
        let org = org_with_members(&[
            ("alice", OrgRole::Owner),
            ("bob", OrgRole::Admin),
            ("carol", OrgRole::Member),
        ]);
        assert!(org.can_manage("alice", false));
        assert!(org.can_manage("bob", false));
        assert!(!org.can_manage("carol", false));
        assert!(org.can_manage("dave", true));
        assert!(org.can_delete("alice", false));
        assert!(!org.can_delete("bob", false));
        assert!(org.can_delete("dave", true));

        assert!(org.can_add_member("alice", false, OrgRole::Owner));
        assert!(org.can_add_member("bob", false, OrgRole::Admin));
        assert!(!org.can_add_member("bob", false, OrgRole::Owner));
        assert!(!org.can_add_member("carol", false, OrgRole::Member));
        assert!(org.can_add_member("dave", true, OrgRole::Owner));

        assert!(org.can_change_member_role("alice", false, OrgRole::Owner, OrgRole::Admin));
        assert!(org.can_change_member_role("bob", false, OrgRole::Member, OrgRole::Admin));
        assert!(!org.can_change_member_role("bob", false, OrgRole::Owner, OrgRole::Admin));
        assert!(!org.can_change_member_role("bob", false, OrgRole::Member, OrgRole::Owner));
        assert!(!org.can_change_member_role("carol", false, OrgRole::Member, OrgRole::Admin));
        assert!(org.can_remove_member("alice", false, OrgRole::Owner));
        assert!(!org.can_remove_member("bob", false, OrgRole::Owner));
        assert!(org.can_remove_member("bob", false, OrgRole::Member));
        assert!(!org.can_remove_member("carol", false, OrgRole::Member));
    }
}
