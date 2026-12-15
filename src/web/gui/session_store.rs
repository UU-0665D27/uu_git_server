use async_trait::async_trait;
use mongodb::{
    Collection, IndexModel,
    bson::{Binary, Bson, DateTime, Document, doc, spec::BinarySubtype},
    options::IndexOptions,
};
use std::time::Duration;
use tower_sessions::{session_store, session::Id, session::Record, SessionStore};

use tower_sessions::cookie::time;

const SESSIONS_COLLECTION: &str = "sessions";
/// Код MongoDB `DuplicateKey` для уникального индекса `_id`.
const DUPLICATE_KEY_CODE: i32 = 11000;
/// Сколько раз пробовать сгенерировать новый ID при коллизии.
const MAX_ID_ATTEMPTS: usize = 8;

#[derive(Clone, Debug)]
pub struct MongoSessionStore {
    collection: Collection<Document>,
}

impl MongoSessionStore {
    pub async fn new() -> Result<Self, mongodb::error::Error> {
        let collection = crate::db::get().collection::<Document>(SESSIONS_COLLECTION);
        let index = IndexModel::builder()
            .keys(doc! { "expires_at": 1 })
            .options(
                IndexOptions::builder()
                    .expire_after(Duration::from_secs(0))
                    .build(),
            )
            .build();
        collection.create_index(index).await?;
        Ok(Self { collection })
    }

    fn record_document(record: &Record) -> session_store::Result<Document> {
        let data =
            rmp_serde::to_vec(record).map_err(|e| session_store::Error::Encode(e.to_string()))?;
        let expiry = record.expiry_date.unix_timestamp();
        let expires_at = DateTime::from_millis(expiry.saturating_mul(1000));

        Ok(doc! {
            "_id": record.id.to_string(),
            "data": Bson::Binary(Binary {
                subtype: BinarySubtype::Generic,
                bytes: data,
            }),
            "expiry_date": expiry,
            "expires_at": expires_at,
        })
    }
}

fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    matches!(
        error.kind.as_ref(),
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(write_error))
            if write_error.code == DUPLICATE_KEY_CODE
    )
}

#[async_trait]
impl SessionStore for MongoSessionStore {
    async fn create(&self, record: &mut Record) -> session_store::Result<()> {
        for _ in 0..MAX_ID_ATTEMPTS {
            let document = Self::record_document(record)?;
            match self.collection.insert_one(document).await {
                Ok(_) => return Ok(()),
                Err(error) if is_duplicate_key(&error) => {
                    // Крайне маловероятная коллизия ID: генерируем новый и пробуем снова.
                    record.id = Id::default();
                }
                Err(error) => return Err(session_store::Error::Backend(error.to_string())),
            }
        }

        Err(session_store::Error::Backend(
            "failed to generate a unique session id".to_string(),
        ))
    }

    async fn save(&self, record: &Record) -> session_store::Result<()> {
        let document = Self::record_document(record)?;
        let id = record.id.to_string();

        self.collection
            .replace_one(doc! { "_id": &id }, document)
            .upsert(true)
            .await
            .map_err(|e| session_store::Error::Backend(e.to_string()))?;
        Ok(())
    }

    async fn load(&self, session_id: &Id) -> session_store::Result<Option<Record>> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let doc = self
            .collection
            .find_one(doc! {
                "_id": session_id.to_string(),
                "expiry_date": { "$gt": now },
            })
            .await
            .map_err(|e| session_store::Error::Backend(e.to_string()))?;

        let Some(doc) = doc else {
            return Ok(None);
        };

        let bytes = match doc.get("data") {
            Some(Bson::Binary(binary)) => binary.bytes.as_slice(),
            _ => {
                return Err(session_store::Error::Decode(
                    "session document has no binary data field".to_string(),
                ));
            }
        };

        Some(
            rmp_serde::from_slice(bytes)
                .map_err(|e| session_store::Error::Decode(e.to_string())),
        )
        .transpose()
    }

    async fn delete(&self, session_id: &Id) -> session_store::Result<()> {
        self.collection
            .delete_one(doc! { "_id": session_id.to_string() })
            .await
            .map_err(|e| session_store::Error::Backend(e.to_string()))?;
        Ok(())
    }
}
