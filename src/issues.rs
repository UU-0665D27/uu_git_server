use mongodb::{
    Collection, Database,
    bson::{Bson, Document, doc, oid::ObjectId},
    options::ReturnDocument,
};

pub const MAX_ISSUE_TITLE_CHARS: usize = 200;
pub const MAX_ISSUE_BODY_CHARS: usize = 50_000;
pub const MAX_COMMENT_BODY_CHARS: usize = 20_000;

const ISSUES_COLLECTION: &str = "issues";
const ISSUE_COUNTERS_COLLECTION: &str = "issue_counters";

/// Состояние issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueState {
    Open,
    Closed,
}

impl IssueState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "open" => Some(Self::Open),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// Количество открытых и закрытых issue в репозитории.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IssueCounts {
    pub open: u64,
    pub closed: u64,
}

impl IssueCounts {
    #[must_use]
    pub const fn total(self) -> u64 {
        self.open.saturating_add(self.closed)
    }
}

/// Комментарий к issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueComment {
    pub author: String,
    pub body: String,
    pub created_at: i64,
}

/// Краткая запись issue для списка (без текста и комментариев).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueSummary {
    pub number: i64,
    pub title: String,
    pub author: String,
    pub state: IssueState,
    pub created_at: i64,
    pub updated_at: i64,
    pub comment_count: i64,
}

/// Полная запись issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub number: i64,
    pub title: String,
    pub body: String,
    pub author: String,
    pub state: IssueState,
    pub created_at: i64,
    pub updated_at: i64,
    pub closed_at: Option<i64>,
    pub closed_by: Option<String>,
    pub comments: Vec<IssueComment>,
}

/// Проверяет и нормализует заголовок issue.
///
/// # Errors
///
/// Возвращает текст ошибки для пользователя, если заголовок пуст, многострочный
/// или слишком длинный.
pub fn validate_issue_title(raw: &str) -> Result<String, &'static str> {
    let title = raw.trim();
    if title.is_empty() {
        return Err("Заголовок не может быть пустым");
    }
    if title.chars().any(char::is_control) {
        return Err("Заголовок должен быть одной строкой");
    }
    if title.chars().count() > MAX_ISSUE_TITLE_CHARS {
        return Err("Заголовок слишком длинный (максимум 200 символов)");
    }
    Ok(title.to_string())
}

/// Проверяет и нормализует описание issue.
///
/// # Errors
///
/// Возвращает текст ошибки, если описание превышает лимит.
pub fn validate_issue_body(raw: &str) -> Result<String, &'static str> {
    if raw.chars().count() > MAX_ISSUE_BODY_CHARS {
        return Err("Описание слишком длинное (максимум 50000 символов)");
    }
    Ok(raw.trim_end().to_string())
}

/// Проверяет и нормализует пару «заголовок + описание».
///
/// # Errors
///
/// Возвращает первую ошибку валидации.
pub fn validate_issue_fields(
    raw_title: &str,
    raw_body: &str,
) -> Result<(String, String), &'static str> {
    let title = validate_issue_title(raw_title)?;
    let body = validate_issue_body(raw_body)?;
    Ok((title, body))
}

/// Проверяет и нормализует текст комментария.
///
/// # Errors
///
/// Возвращает текст ошибки, если комментарий пуст или слишком длинный.
pub fn validate_comment_body(raw: &str) -> Result<String, &'static str> {
    let body = raw.trim();
    if body.is_empty() {
        return Err("Комментарий не может быть пустым");
    }
    if body.chars().count() > MAX_COMMENT_BODY_CHARS {
        return Err("Комментарий слишком длинный (максимум 20000 символов)");
    }
    Ok(body.to_string())
}

/// Может ли пользователь редактировать issue или менять его статус.
///
/// Разрешено автору issue, владельцу репозитория, коллаборанту и администратору.
/// Аноним и псевдопользователь `public` права на изменение не имеют.
#[must_use]
pub fn can_modify_issue(
    user: Option<&str>,
    owner: &str,
    collaborators: &[String],
    issue_author: &str,
    is_admin: bool,
) -> bool {
    let Some(user) = user else {
        return false;
    };
    if user == "public" {
        return false;
    }
    user == owner
        || user == issue_author
        || is_admin
        || collaborators
            .iter()
            .any(|collaborator| collaborator == user)
}

fn required_str<'a>(document: &'a Document, field: &str) -> anyhow::Result<&'a str> {
    document
        .get_str(field)
        .map_err(|_| anyhow::anyhow!("Issue document has invalid '{field}' field"))
}

fn required_i64(document: &Document, field: &str) -> anyhow::Result<i64> {
    document
        .get_i64(field)
        .map_err(|_| anyhow::anyhow!("Issue document has invalid '{field}' field"))
}

fn summary_from_document(document: &Document) -> anyhow::Result<IssueSummary> {
    let state_raw = required_str(document, "state")?;
    let state = IssueState::parse(state_raw)
        .ok_or_else(|| anyhow::anyhow!("Issue document has unknown state '{state_raw}'"))?;
    Ok(IssueSummary {
        number: required_i64(document, "number")?,
        title: required_str(document, "title")?.to_string(),
        author: required_str(document, "author")?.to_string(),
        state,
        created_at: required_i64(document, "created_at")?,
        updated_at: required_i64(document, "updated_at")?,
        comment_count: document.get_i64("comment_count").unwrap_or(0),
    })
}

fn comments_from_document(document: &Document) -> anyhow::Result<Vec<IssueComment>> {
    let Some(items) = document.get_array("comments").ok() else {
        return Ok(Vec::new());
    };
    let mut comments = Vec::with_capacity(items.len());
    for item in items {
        let Bson::Document(comment) = item else {
            return Err(anyhow::anyhow!("Issue comment is not a document"));
        };
        comments.push(IssueComment {
            author: required_str(comment, "author")?.to_string(),
            body: required_str(comment, "body")?.to_string(),
            created_at: required_i64(comment, "created_at")?,
        });
    }
    Ok(comments)
}

fn issue_from_document(document: &Document) -> anyhow::Result<Issue> {
    let summary = summary_from_document(document)?;
    Ok(Issue {
        number: summary.number,
        title: summary.title,
        body: required_str(document, "body")?.to_string(),
        author: summary.author,
        state: summary.state,
        created_at: summary.created_at,
        updated_at: summary.updated_at,
        closed_at: document.get_i64("closed_at").ok(),
        closed_by: document.get_str("closed_by").ok().map(ToOwned::to_owned),
        comments: comments_from_document(document)?,
    })
}

/// Хранилище issue в MongoDB.
pub struct IssueManager {
    db: Database,
}

impl IssueManager {
    #[must_use]
    pub const fn new(db: Database) -> Self {
        Self { db }
    }

    fn issues(&self) -> Collection<Document> {
        self.db.collection(ISSUES_COLLECTION)
    }

    fn counters(&self) -> Collection<Document> {
        self.db.collection(ISSUE_COUNTERS_COLLECTION)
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
            .ok_or_else(|| anyhow::anyhow!("Issue counter did not return a sequence number"))
    }

    /// Создаёт новое issue и возвращает его номер.
    pub async fn create(
        &self,
        owner: &str,
        repo: &str,
        author: &str,
        title: &str,
        body: &str,
        now: i64,
    ) -> anyhow::Result<i64> {
        let number = self.next_number(owner, repo).await?;
        let document = doc! {
            "_id": ObjectId::new(),
            "owner": owner,
            "repo": repo,
            "number": number,
            "title": title,
            "body": body,
            "author": author,
            "state": IssueState::Open.as_str(),
            "created_at": now,
            "updated_at": now,
            "comment_count": 0_i64,
            "comments": [],
        };
        self.issues().insert_one(document).await?;
        Ok(number)
    }

    /// Список issue, новые сверху.
    pub async fn list(
        &self,
        owner: &str,
        repo: &str,
        state: Option<IssueState>,
        skip: u64,
        limit: i64,
    ) -> anyhow::Result<Vec<IssueSummary>> {
        let mut filter = doc! { "owner": owner, "repo": repo };
        if let Some(state) = state {
            filter.insert("state", state.as_str());
        }
        let mut cursor = self
            .issues()
            .find(filter)
            .sort(doc! { "number": -1_i64 })
            .skip(skip)
            .limit(limit)
            .projection(doc! { "body": 0, "comments": 0 })
            .await?;
        let mut issues = Vec::new();
        while cursor.advance().await? {
            let document = cursor.deserialize_current()?;
            issues.push(summary_from_document(&document)?);
        }
        Ok(issues)
    }

    /// Количество открытых и закрытых issue.
    pub async fn counts(&self, owner: &str, repo: &str) -> anyhow::Result<IssueCounts> {
        let collection = self.issues();
        let open = collection
            .count_documents(doc! {
                "owner": owner,
                "repo": repo,
                "state": IssueState::Open.as_str()
            })
            .await?;
        let closed = collection
            .count_documents(doc! {
                "owner": owner,
                "repo": repo,
                "state": IssueState::Closed.as_str()
            })
            .await?;
        Ok(IssueCounts { open, closed })
    }

    /// Загружает issue по номеру.
    pub async fn get(&self, owner: &str, repo: &str, number: i64) -> anyhow::Result<Option<Issue>> {
        let document = self
            .issues()
            .find_one(doc! { "owner": owner, "repo": repo, "number": number })
            .await?;
        document.as_ref().map(issue_from_document).transpose()
    }

    /// Добавляет комментарий; возвращает `false`, если issue не найден.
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
            .issues()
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

    /// Меняет статус issue; возвращает `false`, если issue не найден.
    pub async fn set_state(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        state: IssueState,
        actor: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let update = match state {
            IssueState::Closed => doc! {
                "$set": {
                    "state": IssueState::Closed.as_str(),
                    "closed_at": now,
                    "closed_by": actor,
                    "updated_at": now
                }
            },
            IssueState::Open => doc! {
                "$set": {
                    "state": IssueState::Open.as_str(),
                    "updated_at": now
                },
                "$unset": { "closed_at": "", "closed_by": "" }
            },
        };
        let result = self
            .issues()
            .update_one(
                doc! { "owner": owner, "repo": repo, "number": number },
                update,
            )
            .await?;
        Ok(result.matched_count > 0)
    }

    /// Обновляет заголовок и описание issue; возвращает `false`, если issue не найден.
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
            .issues()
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

    /// Переносит все issue и счётчик номеров репозитория новому владельцу.
    pub async fn transfer_repository(
        &self,
        owner: &str,
        repo: &str,
        new_owner: &str,
    ) -> anyhow::Result<()> {
        self.issues()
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

    /// Удаляет все issue и счётчик номеров репозитория.
    pub async fn delete_for_repo(&self, owner: &str, repo: &str) -> anyhow::Result<()> {
        self.issues()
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
    fn validates_issue_title_and_body() {
        assert_eq!(validate_issue_title("  Bug  ").unwrap(), "Bug");
        assert!(validate_issue_title("   ").is_err());
        assert!(validate_issue_title("line1\nline2").is_err());
        assert!(validate_issue_title(&"a".repeat(MAX_ISSUE_TITLE_CHARS + 1)).is_err());
        assert!(validate_issue_title(&"я".repeat(MAX_ISSUE_TITLE_CHARS)).is_ok());

        assert_eq!(validate_issue_body("text\n\n").unwrap(), "text");
        assert_eq!(validate_issue_body("").unwrap(), "");
        assert!(validate_issue_body(&"я".repeat(MAX_ISSUE_BODY_CHARS + 1)).is_err());
        assert!(validate_issue_fields("", "body").is_err());
    }

    #[test]
    fn validates_comment_body() {
        assert_eq!(validate_comment_body("  hello \n").unwrap(), "hello");
        assert!(validate_comment_body(" \n ").is_err());
        assert!(validate_comment_body(&"x".repeat(MAX_COMMENT_BODY_CHARS + 1)).is_err());
        assert!(validate_comment_body(&"я".repeat(MAX_COMMENT_BODY_CHARS)).is_ok());
    }

    #[test]
    fn issue_modification_permissions() {
        let collaborators = vec!["bob".to_string()];
        assert!(can_modify_issue(
            Some("alice"),
            "alice",
            &collaborators,
            "carol",
            false
        ));
        assert!(can_modify_issue(
            Some("carol"),
            "alice",
            &collaborators,
            "carol",
            false
        ));
        assert!(can_modify_issue(
            Some("bob"),
            "alice",
            &collaborators,
            "carol",
            false
        ));
        assert!(can_modify_issue(
            Some("root"),
            "alice",
            &collaborators,
            "carol",
            true
        ));
        assert!(!can_modify_issue(
            Some("dave"),
            "alice",
            &collaborators,
            "carol",
            false
        ));
        assert!(!can_modify_issue(
            None,
            "alice",
            &collaborators,
            "carol",
            false
        ));
        assert!(!can_modify_issue(
            Some("public"),
            "alice",
            &collaborators,
            "public",
            false
        ));
    }

    #[test]
    fn parses_states_and_counts() {
        assert_eq!(IssueState::parse("open"), Some(IssueState::Open));
        assert_eq!(IssueState::parse("closed"), Some(IssueState::Closed));
        assert_eq!(IssueState::parse("other"), None);
        assert_eq!(IssueState::Open.as_str(), "open");
        assert_eq!(IssueState::Closed.as_str(), "closed");
        let counts = IssueCounts { open: 2, closed: 3 };
        assert_eq!(counts.total(), 5);
    }
}
