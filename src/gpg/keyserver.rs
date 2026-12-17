//! Поиск публичных OpenPGP-ключей на keyserver'ах по идентификатору из подписи.
//!
//! Ключи запрашиваются по HKP-совместимому `/pks/lookup?op=get&search=0x...`
//! и кратковременно кэшируются в памяти, чтобы не ходить в сеть на каждый
//! просмотр истории коммитов. Найденный ключ используется только для проверки
//! подписи и не считается доверенным платформой.

use super::{PUBLIC_KEY_MARKER, SignerId, parse_public_key, public_key_blocks};
use curl::easy::Easy;
use mongodb::{
    Database,
    bson::{DateTime, Document, doc},
};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tracing::warn;

const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const KEYSERVER_KEYS_COLLECTION: &str = "gpg_keyserver_keys";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const POSITIVE_TTL: Duration = Duration::from_hours(24);
const NEGATIVE_TTL: Duration = Duration::from_hours(1);

/// Найденный на keyserver'е публичный ключ и источник, откуда он получен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedKey {
    pub armored: String,
    pub source: String,
}

#[derive(Clone)]
struct CacheEntry {
    expires_at: Instant,
    value: Option<FetchedKey>,
}

static CACHE: LazyLock<Mutex<HashMap<String, CacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Асинхронно ищет ключ отправителя на keyserver'ах.
pub async fn lookup_key(keyservers: &[String], signer: &SignerId) -> Option<FetchedKey> {
    if keyservers.is_empty() || signer.lookup_terms().is_empty() {
        return None;
    }
    let keyservers = keyservers.to_vec();
    let signer = signer.clone();
    tokio::task::spawn_blocking(move || lookup_key_blocking(&keyservers, &signer))
        .await
        .unwrap_or_else(|error| {
            warn!("GPG keyserver lookup task failed: {error}");
            None
        })
}

fn lookup_key_blocking(keyservers: &[String], signer: &SignerId) -> Option<FetchedKey> {
    for term in signer.lookup_terms() {
        for server in keyservers {
            let server = server.trim().trim_end_matches('/');
            let Some(url) = keyserver_url(server, term) else {
                warn!("Skipping invalid GPG keyserver URL: {server}");
                continue;
            };
            match cache_get(&url) {
                CacheLookup::Found(found) => return Some(found),
                CacheLookup::NotFound => continue,
                CacheLookup::Miss => {}
            }
            match fetch_key(&url) {
                Ok(Some(response)) => {
                    if let Some(found) = select_fetched_key(&response, signer, server) {
                        cache_insert(url, Some(found.clone()), POSITIVE_TTL);
                        return Some(found);
                    }
                    cache_insert(url, None, NEGATIVE_TTL);
                }
                Ok(None) => {
                    cache_insert(url, None, NEGATIVE_TTL);
                }
                Err(error) => {
                    warn!("GPG keyserver lookup failed for {server}: {error}");
                }
            }
        }
    }
    None
}

fn select_fetched_key(response: &str, signer: &SignerId, source: &str) -> Option<FetchedKey> {
    for block in public_key_blocks(response) {
        let Ok(parsed) = parse_public_key(block) else {
            continue;
        };
        if parsed.matches_signer(signer) {
            return Some(FetchedKey {
                armored: parsed.armored,
                source: source.to_string(),
            });
        }
    }
    None
}

/// Загружает ранее скачанные с keyserver'ов ключи, подходящие к отправителям.
pub async fn load_saved_keys(
    db: &Database,
    signers: &[SignerId],
) -> anyhow::Result<Vec<FetchedKey>> {
    let mut terms: Vec<String> = Vec::new();
    for signer in signers {
        for term in signer.lookup_terms() {
            let term = term.to_ascii_lowercase();
            if !terms.contains(&term) {
                terms.push(term);
            }
        }
    }
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let collection = db.collection::<Document>(KEYSERVER_KEYS_COLLECTION);
    let mut cursor = collection
        .find(doc! { "lookup_terms": { "$in": terms } })
        .await?;
    let mut keys = Vec::new();
    while cursor.advance().await? {
        let document = cursor.deserialize_current()?;
        let (Ok(armored), Ok(source)) = (document.get_str("armored"), document.get_str("source"))
        else {
            warn!("Skipping malformed saved keyserver key document");
            continue;
        };
        keys.push(FetchedKey {
            armored: armored.to_string(),
            source: source.to_string(),
        });
    }
    Ok(keys)
}

/// Сохраняет скачанный с keyserver'а ключ в MongoDB как недоверенный кэш.
pub async fn save_fetched_key(
    db: &Database,
    key: &FetchedKey,
    signer: &SignerId,
) -> anyhow::Result<()> {
    let parsed = public_key_blocks(&key.armored)
        .into_iter()
        .filter_map(|block| parse_public_key(block).ok())
        .find(|parsed| parsed.matches_signer(signer))
        .ok_or_else(|| anyhow::anyhow!("fetched key does not match signer"))?;
    let terms = parsed.lookup_terms();
    let fingerprint = parsed.info.fingerprint_hex.clone();
    let document = doc! {
        "_id": &fingerprint,
        "armored": &parsed.armored,
        "source": &key.source,
        "lookup_terms": terms,
        "fetched_at": DateTime::now(),
    };
    db.collection::<Document>(KEYSERVER_KEYS_COLLECTION)
        .replace_one(doc! { "_id": &fingerprint }, document)
        .upsert(true)
        .await?;
    Ok(())
}

fn keyserver_url(base: &str, term: &str) -> Option<String> {
    let base = base.trim_end_matches('/');
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        return None;
    }
    if base.contains("{key}") {
        return Some(base.replace("{key}", term));
    }
    let mut url = String::with_capacity(base.len() + term.len() + 40);
    let _ = write!(
        url,
        "{base}/pks/lookup?op=get&search=0x{}",
        term.to_ascii_uppercase()
    );
    Some(url)
}

fn fetch_key(url: &str) -> Result<Option<String>, String> {
    let mut easy = Easy::new();
    easy.url(url).map_err(|error| error.to_string())?;
    easy.useragent(concat!("uu_git_server/", env!("CARGO_PKG_VERSION")))
        .map_err(|error| error.to_string())?;
    easy.connect_timeout(CONNECT_TIMEOUT)
        .map_err(|error| error.to_string())?;
    easy.timeout(REQUEST_TIMEOUT)
        .map_err(|error| error.to_string())?;
    easy.follow_location(true)
        .map_err(|error| error.to_string())?;
    easy.max_redirections(3)
        .map_err(|error| error.to_string())?;

    let mut body = Vec::new();
    {
        let mut transfer = easy.transfer();
        transfer
            .write_function(|data| {
                if body.len().saturating_add(data.len()) > MAX_RESPONSE_BYTES {
                    return Ok(0);
                }
                body.extend_from_slice(data);
                Ok(data.len())
            })
            .map_err(|error| error.to_string())?;
        transfer
            .perform()
            .map_err(|error| format!("ошибка HTTP-запроса: {error}"))?;
    }

    let code = easy.response_code().map_err(|error| error.to_string())?;
    if code == 404 {
        return Ok(None);
    }
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    let text = String::from_utf8(body).map_err(|error| format!("ответ не в UTF-8: {error}"))?;
    Ok(text.contains(PUBLIC_KEY_MARKER).then_some(text))
}

enum CacheLookup {
    Miss,
    NotFound,
    Found(FetchedKey),
}

fn cache_get(url: &str) -> CacheLookup {
    let now = Instant::now();
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let result = match cache.get(url) {
        None => CacheLookup::Miss,
        Some(entry) if entry.expires_at <= now => {
            cache.remove(url);
            CacheLookup::Miss
        }
        Some(entry) => entry
            .value
            .clone()
            .map_or(CacheLookup::NotFound, CacheLookup::Found),
    };
    drop(cache);
    result
}

fn cache_insert(url: String, value: Option<FetchedKey>, ttl: Duration) {
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    cache.insert(
        url,
        CacheEntry {
            expires_at: Instant::now() + ttl,
            value,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration as StdDuration;

    #[test]
    fn builds_hkp_lookup_urls() {
        assert_eq!(
            keyserver_url("https://keys.openpgp.org/", "B5690EEEBB952194").as_deref(),
            Some("https://keys.openpgp.org/pks/lookup?op=get&search=0xB5690EEEBB952194")
        );
        assert_eq!(
            keyserver_url("https://keys.example.test/{key}", "ABCD").as_deref(),
            Some("https://keys.example.test/ABCD")
        );
        assert!(keyserver_url("file:///etc/passwd", "ABCD").is_none());
        assert!(keyserver_url("ftp://keys.example.test", "ABCD").is_none());
    }

    const TEST_PUBLIC_KEY: &str = include_str!("../../tests/fixtures/gpg_test_key.asc");

    #[test]
    fn fetches_key_from_hkp_server_and_caches_result() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (request_tx, request_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; 2048];
            let read = stream.read(&mut buffer).unwrap();
            request_tx
                .send(String::from_utf8_lossy(&buffer[..read]).into_owned())
                .unwrap();
            let body = format!("garbage\n{TEST_PUBLIC_KEY}\n");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/pgp-keys\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });

        let signer = SignerId {
            fingerprint: Some("b7d125cd853015b6298934d73412b8c31c7df3df".to_string()),
            key_id: None,
        };
        let keyservers = vec![format!("http://{address}")];
        let found = lookup_key_blocking(&keyservers, &signer).unwrap();
        assert_eq!(found.source, format!("http://{address}"));
        assert!(found.armored.contains(PUBLIC_KEY_MARKER));
        let parsed = parse_public_key(&found.armored).unwrap();
        assert_eq!(
            parsed.info.fingerprint_hex,
            "b7d125cd853015b6298934d73412b8c31c7df3df"
        );
        let request = request_rx.recv_timeout(StdDuration::from_secs(2)).unwrap();
        assert!(
            request.contains(
                "GET /pks/lookup?op=get&search=0xB7D125CD853015B6298934D73412B8C31C7DF3DF"
            )
        );
        server.join().unwrap();

        // Повторный запрос берётся из кэша и не требует живого сервера.
        let cached = lookup_key_blocking(&keyservers, &signer).unwrap();
        assert_eq!(cached, found);
    }
}
