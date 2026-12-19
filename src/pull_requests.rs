//! Pull request: ветка-источник → целевая ветка в том же репозитории.
//!
//! Хранение и права устроены по образцу issue: MongoDB-коллекции
//! `pull_requests` и `pr_counters`, комментарии с историей правок и
//! счётчиком, перенос/удаление вместе с репозиторием.

use mongodb::{
    Collection, Database,
    bson::{Bson, Document, doc, oid::ObjectId},
    options::ReturnDocument,
};

pub const MAX_PULL_TITLE_CHARS: usize = 200;
pub const MAX_PULL_BODY_CHARS: usize = 50_000;
pub const MAX_PULL_COMMENT_BODY_CHARS: usize = 20_000;

const PULLS_COLLECTION: &str = "pull_requests";
const PULL_COUNTERS_COLLECTION: &str = "pr_counters";

/// Состояние pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullState {
    Open,
    Closed,
    Merged,
}

impl PullState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Merged => "merged",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "open" => Some(Self::Open),
            "closed" => Some(Self::Closed),
            "merged" => Some(Self::Merged),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "Открыт",
            Self::Closed => "Закрыт",
            Self::Merged => "Слит",
        }
    }
}

/// Количество PR в каждом состоянии.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PullCounts {
    pub open: u64,
    pub merged: u64,
    pub closed: u64,
}

impl PullCounts {
    #[must_use]
    pub const fn total(self) -> u64 {
        self.open
            .saturating_add(self.merged)
            .saturating_add(self.closed)
    }
}

/// Предыдущая версия комментария.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullCommentRevision {
    pub body: String,
    pub edited_at: i64,
    pub edited_by: String,
}

/// Комментарий к pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullComment {
    /// Hex-строка BSON `ObjectId`.
    pub id: String,
    pub author: String,
    pub body: String,
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub edited_by: Option<String>,
    pub revisions: Vec<PullCommentRevision>,
}

/// Краткая запись PR для списка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullSummary {
    pub number: i64,
    pub title: String,
    pub author: String,
    pub state: PullState,
    pub source_owner: String,
    pub source_repo: String,
    pub source_branch: String,
    pub target_branch: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub comment_count: i64,
}

/// Полная запись pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    pub number: i64,
    pub title: String,
    pub body: String,
    pub author: String,
    pub state: PullState,
    pub source_owner: String,
    pub source_repo: String,
    pub source_branch: String,
    pub target_branch: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub closed_at: Option<i64>,
    pub closed_by: Option<String>,
    pub merged_at: Option<i64>,
    pub merged_by: Option<String>,
    pub merge_commit: Option<String>,
    pub comments: Vec<PullComment>,
}

/// Проверяет и нормализует заголовок PR.
///
/// # Errors
///
/// Возвращает текст ошибки, если заголовок пуст, многострочный или слишком длинный.
pub fn validate_pull_title(raw: &str) -> Result<String, &'static str> {
    let title = raw.trim();
    if title.is_empty() {
        return Err("Заголовок не может быть пустым");
    }
    if title.chars().any(char::is_control) {
        return Err("Заголовок должен быть одной строкой");
    }
    if title.chars().count() > MAX_PULL_TITLE_CHARS {
        return Err("Заголовок слишком длинный (максимум 200 символов)");
    }
    Ok(title.to_string())
}

/// Проверяет и нормализует описание PR.
///
/// # Errors
///
/// Возвращает текст ошибки при превышении лимита.
pub fn validate_pull_body(raw: &str) -> Result<String, &'static str> {
    if raw.chars().count() > MAX_PULL_BODY_CHARS {
        return Err("Описание слишком длинное (максимум 50000 символов)");
    }
    Ok(raw.trim_end().to_string())
}

/// Проверяет заголовок и описание PR.
///
/// # Errors
///
/// Возвращает первую ошибку валидации.
pub fn validate_pull_fields(
    raw_title: &str,
    raw_body: &str,
) -> Result<(String, String), &'static str> {
    let title = validate_pull_title(raw_title)?;
    let body = validate_pull_body(raw_body)?;
    Ok((title, body))
}

/// Проверяет и нормализует текст комментария к PR.
///
/// # Errors
///
/// Возвращает текст ошибки, если комментарий пуст или слишком длинный.
pub fn validate_pull_comment_body(raw: &str) -> Result<String, &'static str> {
    let body = raw.trim();
    if body.is_empty() {
        return Err("Комментарий не может быть пустым");
    }
    if body.chars().count() > MAX_PULL_COMMENT_BODY_CHARS {
        return Err("Комментарий слишком длинный (максимум 20000 символов)");
    }
    Ok(body.to_string())
}

/// Проверяет и нормализует ветки PR. В одном репозитории ветки должны
/// различаться; в разных репозиториях форк-сети совпадение имён допустимо.
///
/// # Errors
///
/// Возвращает текст ошибки для недопустимого имени или совпадающих веток.
pub fn validate_pull_branches_for(
    raw_source: &str,
    raw_target: &str,
    same_repository: bool,
) -> Result<(String, String), &'static str> {
    let source = crate::mirror::normalize_branch_name(raw_source)
        .map_err(|_| "Недопустимое имя исходной ветки")?;
    let target = crate::mirror::normalize_branch_name(raw_target)
        .map_err(|_| "Недопустимое имя целевой ветки")?;
    if same_repository && source == target {
        return Err("Исходная и целевая ветки не должны совпадать");
    }
    Ok((source, target))
}

/// Проверяет и нормализует ветки PR в одном репозитории: они должны быть разными.
///
/// # Errors
///
/// Возвращает текст ошибки для недопустимого имени или совпадающих веток.
pub fn validate_pull_branches(
    raw_source: &str,
    raw_target: &str,
) -> Result<(String, String), &'static str> {
    validate_pull_branches_for(raw_source, raw_target, true)
}

/// Может ли пользователь редактировать PR или менять его состояние.
///
/// Разрешено автору PR, владельцу репозитория, коллаборанту, участнику
/// организации-владельца и администратору. `public` и аноним не могут.
#[must_use]
pub fn can_modify_pull_as(
    user: Option<&str>,
    owner: &str,
    collaborators: &[String],
    pr_author: &str,
    is_admin: bool,
    is_organization_member: bool,
) -> bool {
    let Some(user) = user else {
        return false;
    };
    if user == "public" {
        return false;
    }
    user == owner
        || user == pr_author
        || is_admin
        || is_organization_member
        || collaborators
            .iter()
            .any(|collaborator| collaborator == user)
}

/// Может ли пользователь редактировать комментарий к PR.
#[must_use]
pub fn can_edit_pull_comment_as(
    user: Option<&str>,
    owner: &str,
    collaborators: &[String],
    comment_author: &str,
    is_admin: bool,
    is_organization_member: bool,
) -> bool {
    can_modify_pull_as(
        user,
        owner,
        collaborators,
        comment_author,
        is_admin,
        is_organization_member,
    )
}

/// Может ли пользователь слить PR в целевую ветку.
///
/// Слияние меняет ветку репозитория, поэтому нужно право записи:
/// владелец-пользователь, участник организации-владельца или админ сайта.
#[must_use]
pub fn can_merge_pull(
    user: Option<&str>,
    owner: &str,
    is_organization_member: bool,
    is_admin: bool,
) -> bool {
    let Some(user) = user else {
        return false;
    };
    user != "public" && (is_admin || user == owner || is_organization_member)
}

fn required_str<'a>(document: &'a Document, field: &str) -> anyhow::Result<&'a str> {
    document
        .get_str(field)
        .map_err(|_| anyhow::anyhow!("Pull request document has invalid '{field}' field"))
}

fn required_i64(document: &Document, field: &str) -> anyhow::Result<i64> {
    document
        .get_i64(field)
        .map_err(|_| anyhow::anyhow!("Pull request document has invalid '{field}' field"))
}

fn summary_from_document(document: &Document) -> anyhow::Result<PullSummary> {
    let state_raw = required_str(document, "state")?;
    let state = PullState::parse(state_raw)
        .ok_or_else(|| anyhow::anyhow!("Pull request document has unknown state '{state_raw}'"))?;
    let owner = required_str(document, "owner")?;
    let repo = required_str(document, "repo")?;
    let source_owner = document
        .get_str("source_owner")
        .unwrap_or(owner)
        .to_string();
    let source_repo = document.get_str("source_repo").unwrap_or(repo).to_string();
    Ok(PullSummary {
        number: required_i64(document, "number")?,
        title: required_str(document, "title")?.to_string(),
        author: required_str(document, "author")?.to_string(),
        state,
        source_owner,
        source_repo,
        source_branch: required_str(document, "source_branch")?.to_string(),
        target_branch: required_str(document, "target_branch")?.to_string(),
        created_at: required_i64(document, "created_at")?,
        updated_at: required_i64(document, "updated_at")?,
        comment_count: document.get_i64("comment_count").unwrap_or(0),
    })
}

fn comment_revisions_from_document(comment: &Document) -> anyhow::Result<Vec<PullCommentRevision>> {
    let Some(items) = comment.get_array("revisions").ok() else {
        return Ok(Vec::new());
    };
    let mut revisions = Vec::with_capacity(items.len());
    for item in items {
        let Bson::Document(revision) = item else {
            return Err(anyhow::anyhow!(
                "Pull request comment revision is not a document"
            ));
        };
        revisions.push(PullCommentRevision {
            body: required_str(revision, "body")?.to_string(),
            edited_at: required_i64(revision, "edited_at")?,
            edited_by: required_str(revision, "edited_by")?.to_string(),
        });
    }
    Ok(revisions)
}

fn comments_from_document(document: &Document) -> anyhow::Result<Vec<PullComment>> {
    let Some(items) = document.get_array("comments").ok() else {
        return Ok(Vec::new());
    };
    let mut comments = Vec::with_capacity(items.len());
    for item in items {
        let Bson::Document(comment) = item else {
            return Err(anyhow::anyhow!("Pull request comment is not a document"));
        };
        let id = comment
            .get_object_id("_id")
            .map_err(|_| anyhow::anyhow!("Pull request comment has invalid '_id' field"))?
            .to_hex();
        comments.push(PullComment {
            id,
            author: required_str(comment, "author")?.to_string(),
            body: required_str(comment, "body")?.to_string(),
            created_at: required_i64(comment, "created_at")?,
            edited_at: comment.get_i64("edited_at").ok(),
            edited_by: comment.get_str("edited_by").ok().map(ToOwned::to_owned),
            revisions: comment_revisions_from_document(comment)?,
        });
    }
    Ok(comments)
}

fn pull_from_document(document: &Document) -> anyhow::Result<PullRequest> {
    let summary = summary_from_document(document)?;
    Ok(PullRequest {
        number: summary.number,
        title: summary.title,
        body: required_str(document, "body")?.to_string(),
        author: summary.author,
        state: summary.state,
        source_owner: summary.source_owner,
        source_repo: summary.source_repo,
        source_branch: summary.source_branch,
        target_branch: summary.target_branch,
        created_at: summary.created_at,
        updated_at: summary.updated_at,
        closed_at: document.get_i64("closed_at").ok(),
        closed_by: document.get_str("closed_by").ok().map(ToOwned::to_owned),
        merged_at: document.get_i64("merged_at").ok(),
        merged_by: document.get_str("merged_by").ok().map(ToOwned::to_owned),
        merge_commit: document.get_str("merge_commit").ok().map(ToOwned::to_owned),
        comments: comments_from_document(document)?,
    })
}

/// Хранилище pull request в MongoDB.
pub struct PullRequestManager {
    db: Database,
}

impl PullRequestManager {
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    fn pulls(&self) -> Collection<Document> {
        self.db.collection(PULLS_COLLECTION)
    }

    fn counters(&self) -> Collection<Document> {
        self.db.collection(PULL_COUNTERS_COLLECTION)
    }

    fn counter_id(owner: &str, repo: &str) -> String {
        format!("{owner}/{repo}")
    }

    async fn next_number(&self, owner: &str, repo: &str) -> anyhow::Result<i64> {
        let document = self
            .counters()
            .find_one_and_update(
                doc! { "_id": Self::counter_id(owner, repo) },
                doc! { "$inc": { "seq": 1_i64 } },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?;
        document
            .as_ref()
            .and_then(|doc| doc.get_i64("seq").ok())
            .ok_or_else(|| anyhow::anyhow!("Pull request counter did not return a sequence number"))
    }

    /// Создаёт PR и возвращает его номер.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        owner: &str,
        repo: &str,
        source_owner: &str,
        source_repo: &str,
        author: &str,
        title: &str,
        body: &str,
        source_branch: &str,
        target_branch: &str,
        now: i64,
    ) -> anyhow::Result<i64> {
        let number = self.next_number(owner, repo).await?;
        let document = doc! {
            "_id": ObjectId::new(),
            "owner": owner,
            "repo": repo,
            "source_owner": source_owner,
            "source_repo": source_repo,
            "number": number,
            "title": title,
            "body": body,
            "author": author,
            "state": PullState::Open.as_str(),
            "source_branch": source_branch,
            "target_branch": target_branch,
            "created_at": now,
            "updated_at": now,
            "comment_count": 0_i64,
            "comments": [],
        };
        self.pulls().insert_one(document).await?;
        Ok(number)
    }

    /// Список PR, новые сверху.
    pub async fn list(
        &self,
        owner: &str,
        repo: &str,
        state: Option<PullState>,
        skip: u64,
        limit: i64,
    ) -> anyhow::Result<Vec<PullSummary>> {
        let mut filter = doc! { "owner": owner, "repo": repo };
        if let Some(state) = state {
            filter.insert("state", state.as_str());
        }
        let mut cursor = self
            .pulls()
            .find(filter)
            .sort(doc! { "number": -1_i64 })
            .skip(skip)
            .limit(limit)
            .projection(doc! { "body": 0, "comments": 0 })
            .await?;
        let mut pulls = Vec::new();
        while cursor.advance().await? {
            let document = cursor.deserialize_current()?;
            pulls.push(summary_from_document(&document)?);
        }
        Ok(pulls)
    }

    /// Количество PR по состояниям.
    pub async fn counts(&self, owner: &str, repo: &str) -> anyhow::Result<PullCounts> {
        let collection = self.pulls();
        let open = collection
            .count_documents(doc! {
                "owner": owner,
                "repo": repo,
                "state": PullState::Open.as_str()
            })
            .await?;
        let merged = collection
            .count_documents(doc! {
                "owner": owner,
                "repo": repo,
                "state": PullState::Merged.as_str()
            })
            .await?;
        let closed = collection
            .count_documents(doc! {
                "owner": owner,
                "repo": repo,
                "state": PullState::Closed.as_str()
            })
            .await?;
        Ok(PullCounts {
            open,
            merged,
            closed,
        })
    }

    /// Загружает PR по номеру.
    pub async fn get(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
    ) -> anyhow::Result<Option<PullRequest>> {
        let document = self
            .pulls()
            .find_one(doc! { "owner": owner, "repo": repo, "number": number })
            .await?;
        document.as_ref().map(pull_from_document).transpose()
    }

    /// Добавляет комментарий; возвращает `false`, если PR не найден.
    pub async fn add_comment(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        author: &str,
        body: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let comment = doc! {
            "_id": ObjectId::new(),
            "author": author,
            "body": body,
            "created_at": now,
        };
        let result = self
            .pulls()
            .update_one(
                doc! { "owner": owner, "repo": repo, "number": number },
                doc! {
                    "$push": { "comments": comment },
                    "$inc": { "comment_count": 1_i64 },
                    "$set": { "updated_at": now }
                },
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Редактирует комментарий, сохраняя предыдущий текст в историю.
    #[allow(clippy::too_many_arguments)]
    pub async fn edit_comment(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        comment_id: ObjectId,
        old_body: &str,
        new_body: &str,
        editor: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let revision = doc! {
            "body": old_body,
            "edited_at": now,
            "edited_by": editor,
        };
        let result = self
            .pulls()
            .update_one(
                doc! {
                    "owner": owner,
                    "repo": repo,
                    "number": number,
                    "comments": {
                        "$elemMatch": {
                            "_id": comment_id,
                            "body": old_body
                        }
                    }
                },
                doc! {
                    "$set": {
                        "comments.$.body": new_body,
                        "comments.$.edited_at": now,
                        "comments.$.edited_by": editor,
                        "updated_at": now
                    },
                    "$push": {
                        "comments.$.revisions": revision
                    }
                },
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Удаляет комментарий и уменьшает `comment_count`.
    pub async fn delete_comment(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        comment_id: ObjectId,
        now: i64,
    ) -> anyhow::Result<bool> {
        let result = self
            .pulls()
            .update_one(
                doc! {
                    "owner": owner,
                    "repo": repo,
                    "number": number,
                    "comments._id": comment_id,
                },
                doc! {
                    "$pull": { "comments": { "_id": comment_id } },
                    "$inc": { "comment_count": -1_i64 },
                    "$set": { "updated_at": now }
                },
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Меняет состояние open/closed; слитый PR не переоткрывается.
    pub async fn set_state(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        state: PullState,
        actor: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        if state == PullState::Merged {
            return Ok(false);
        }
        let update = match state {
            PullState::Closed => doc! {
                "$set": {
                    "state": PullState::Closed.as_str(),
                    "closed_at": now,
                    "closed_by": actor,
                    "updated_at": now
                }
            },
            PullState::Open => doc! {
                "$set": {
                    "state": PullState::Open.as_str(),
                    "updated_at": now
                },
                "$unset": { "closed_at": "", "closed_by": "" }
            },
            PullState::Merged => unreachable!(),
        };
        let result = self
            .pulls()
            .update_one(
                doc! {
                    "owner": owner,
                    "repo": repo,
                    "number": number,
                    "state": { "$in": [PullState::Open.as_str(), PullState::Closed.as_str()] }
                },
                update,
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Отмечает открытый PR слитым с указанным коммитом.
    pub async fn mark_merged(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        actor: &str,
        merge_commit: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let result = self
            .pulls()
            .update_one(
                doc! {
                    "owner": owner,
                    "repo": repo,
                    "number": number,
                    "state": PullState::Open.as_str()
                },
                doc! {
                    "$set": {
                        "state": PullState::Merged.as_str(),
                        "merged_at": now,
                        "merged_by": actor,
                        "merge_commit": merge_commit,
                        "updated_at": now
                    },
                    "$unset": { "closed_at": "", "closed_by": "" }
                },
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Обновляет заголовок и описание PR.
    pub async fn update_text(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        title: &str,
        body: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let result = self
            .pulls()
            .update_one(
                doc! { "owner": owner, "repo": repo, "number": number },
                doc! {
                    "$set": {
                        "title": title,
                        "body": body,
                        "updated_at": now
                    }
                },
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Переносит PR и счётчик номеров репозитория новому владельцу.
    pub async fn transfer_repository(
        &self,
        owner: &str,
        repo: &str,
        new_owner: &str,
    ) -> anyhow::Result<()> {
        // Сначала обновляем ссылки PR из других репозиториев, где этот
        // репозиторий является источником (включая PR самого репозитория).
        self.pulls()
            .update_many(
                doc! { "source_owner": owner, "source_repo": repo },
                doc! { "$set": { "source_owner": new_owner } },
            )
            .await?;
        self.pulls()
            .update_many(
                doc! { "owner": owner, "repo": repo },
                doc! { "$set": { "owner": new_owner } },
            )
            .await?;

        let old_id = Self::counter_id(owner, repo);
        let new_id = Self::counter_id(new_owner, repo);
        if let Some(counter) = self.counters().find_one(doc! { "_id": &old_id }).await?
            && let Ok(seq) = counter.get_i64("seq")
        {
            self.counters()
                .update_one(doc! { "_id": &new_id }, doc! { "$max": { "seq": seq } })
                .upsert(true)
                .await?;
            self.counters().delete_one(doc! { "_id": &old_id }).await?;
        }
        Ok(())
    }

    /// Удаляет все PR и счётчик номеров репозитория.
    pub async fn delete_for_repo(&self, owner: &str, repo: &str) -> anyhow::Result<()> {
        self.pulls()
            .delete_many(doc! { "owner": owner, "repo": repo })
            .await?;
        self.counters()
            .delete_one(doc! { "_id": Self::counter_id(owner, repo) })
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_fields_and_branches() {
        assert_eq!(validate_pull_title("  Feature  ").unwrap(), "Feature");
        assert!(validate_pull_title("   ").is_err());
        assert!(validate_pull_title("a\nb").is_err());
        assert!(validate_pull_title(&"я".repeat(MAX_PULL_TITLE_CHARS + 1)).is_err());
        assert_eq!(validate_pull_body("text\n\n").unwrap(), "text");
        assert!(validate_pull_body(&"я".repeat(MAX_PULL_BODY_CHARS + 1)).is_err());

        let (source, target) = validate_pull_branches(" refs/heads/feature ", "main").unwrap();
        assert_eq!(source, "feature");
        assert_eq!(target, "main");
        assert!(validate_pull_branches("main", "main").is_err());
        assert!(validate_pull_branches("bad branch", "main").is_err());
        assert!(validate_pull_branches("", "main").is_err());
        assert_eq!(
            validate_pull_branches_for("main", "main", false).unwrap(),
            ("main".to_string(), "main".to_string())
        );
    }

    #[test]
    fn validates_comment_body() {
        assert_eq!(validate_pull_comment_body("  hi \n").unwrap(), "hi");
        assert!(validate_pull_comment_body(" \n ").is_err());
        assert!(validate_pull_comment_body(&"x".repeat(MAX_PULL_COMMENT_BODY_CHARS + 1)).is_err());
    }

    #[test]
    fn permissions_match_issue_rules_and_merge_requires_write() {
        let collaborators = vec!["bob".to_string()];
        assert!(can_modify_pull_as(
            Some("alice"),
            "alice",
            &collaborators,
            "carol",
            false,
            false
        ));
        assert!(can_modify_pull_as(
            Some("carol"),
            "alice",
            &collaborators,
            "carol",
            false,
            false
        ));
        assert!(can_modify_pull_as(
            Some("bob"),
            "alice",
            &collaborators,
            "carol",
            false,
            false
        ));
        assert!(can_modify_pull_as(
            Some("orgmember"),
            "acme",
            &collaborators,
            "carol",
            false,
            true
        ));
        assert!(!can_modify_pull_as(
            Some("dave"),
            "alice",
            &collaborators,
            "carol",
            false,
            false
        ));
        assert!(!can_modify_pull_as(
            Some("public"),
            "alice",
            &collaborators,
            "public",
            false,
            false
        ));
        assert!(!can_modify_pull_as(
            None,
            "alice",
            &collaborators,
            "carol",
            false,
            false
        ));
        assert!(can_edit_pull_comment_as(
            Some("carol"),
            "alice",
            &collaborators,
            "carol",
            false,
            false
        ));

        assert!(can_merge_pull(Some("alice"), "alice", false, false));
        assert!(can_merge_pull(Some("orgmember"), "acme", true, false));
        assert!(can_merge_pull(Some("root"), "alice", false, true));
        assert!(!can_merge_pull(Some("bob"), "alice", false, false));
        assert!(!can_merge_pull(Some("public"), "alice", false, true));
        assert!(!can_merge_pull(None, "alice", false, false));
    }

    #[test]
    fn parses_states_and_counts() {
        assert_eq!(PullState::parse("open"), Some(PullState::Open));
        assert_eq!(PullState::parse(" closed "), Some(PullState::Closed));
        assert_eq!(PullState::parse("merged"), Some(PullState::Merged));
        assert_eq!(PullState::parse("other"), None);
        assert_eq!(PullState::Open.as_str(), "open");
        assert_eq!(PullState::Merged.label(), "Слит");
        let counts = PullCounts {
            open: 1,
            merged: 2,
            closed: 3,
        };
        assert_eq!(counts.total(), 6);
    }
}
