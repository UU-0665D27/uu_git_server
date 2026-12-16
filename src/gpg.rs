//! OpenPGP-ключи пользователей и проверка GPG-подписей коммитов.
//!
//! Ключи хранятся в MongoDB как нормализованные ASCII-armored публичные ключи,
//! а разбор, метаданные и криптографическая проверка выполняются в процессе
//! через `pgp` (rPGP), без запуска `gpg`/`git`.

use crate::auth::User;
use pgp::{
    composed::{ArmorOptions, Deserializable, DetachedSignature, SignedPublicKey},
    crypto::public_key::PublicKeyAlgorithm,
    packet::Signature,
    types::{Fingerprint, KeyDetails, KeyId, Timestamp},
};

/// Максимальный размер принимаемого armored-ключа.
const MAX_KEY_BYTES: usize = 64 * 1024;
const PUBLIC_KEY_MARKER: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PRIVATE_KEY_MARKER: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";

/// Метаданные публичного GPG-ключа для отображения в интерфейсе.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct GpgKeyInfo {
    /// Отформатированный fingerprint (верхний регистр, группы по 4 символа).
    pub fingerprint: String,
    /// Нормализованный fingerprint (нижний регистр без пробелов), ключ для удаления.
    pub fingerprint_hex: String,
    /// Все User ID из ключа, основной — первым.
    pub user_ids: Vec<String>,
    /// Алгоритм основного ключа.
    pub algorithm: String,
    /// Дата создания ключа (YYYY-MM-DD).
    pub created: String,
    /// Дата истечения срока действия (YYYY-MM-DD), если срок задан.
    pub expires: Option<String>,
}

impl GpgKeyInfo {
    /// Основной User ID ключа (первый в списке).
    #[must_use]
    pub fn primary_uid(&self) -> Option<&str> {
        self.user_ids.first().map(String::as_str)
    }
}

/// Разобранный и проверенный публичный ключ.
#[derive(Debug)]
pub struct ParsedPublicKey {
    /// Нормализованный ASCII-armored публичный ключ для хранения.
    pub armored: String,
    /// Метаданные для отображения.
    pub info: GpgKeyInfo,
    key: SignedPublicKey,
}

/// Подпись коммита, извлечённая из объекта коммита.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSignature {
    /// ASCII-armored detached-подпись из заголовка `gpgsig`.
    pub armor: String,
    /// Точные байты коммита, покрытые подписью (без строки `gpgsig`).
    pub signed_data: Vec<u8>,
}

/// Результат проверки подписи коммита по сохранённым ключам пользователей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Подпись верна и соответствует ключу пользователя `owner`.
    Valid {
        owner: String,
        /// Fingerprint основного ключа пользователя (отформатированный).
        fingerprint: String,
        /// Основной User ID ключа.
        uid: Option<String>,
    },
    /// Подпись сделана ключом, которого нет у зарегистрированных пользователей.
    Unknown {
        /// Fingerprint или Key ID из подписи, если его удалось извлечь.
        signer: Option<String>,
    },
    /// Подпись не разобралась или не прошла криптографическую проверку.
    Invalid {
        /// Краткая причина для подсказки/диагностики.
        reason: String,
    },
}

/// Разбирает и валидирует ASCII-armored публичный GPG-ключ.
pub fn parse_public_key(input: &str) -> Result<ParsedPublicKey, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Вставьте публичный GPG-ключ".to_string());
    }
    if trimmed.len() > MAX_KEY_BYTES {
        return Err("GPG-ключ слишком большой (максимум 64 КБ)".to_string());
    }
    if trimmed.contains(PRIVATE_KEY_MARKER) {
        return Err("Приватный GPG-ключ не принимается: нужен только публичный".to_string());
    }
    if !trimmed.contains(PUBLIC_KEY_MARKER) {
        return Err(
            "Ожидается публичный GPG-ключ в armor-формате (-----BEGIN PGP PUBLIC KEY BLOCK-----)"
                .to_string(),
        );
    }
    if trimmed.matches(PUBLIC_KEY_MARKER).count() > 1 {
        return Err("Ожидается один GPG-ключ; вставлено несколько".to_string());
    }

    let (mut keys, _headers) = SignedPublicKey::from_string_many(trimmed)
        .map_err(|e| format!("Не удалось разобрать GPG-ключ: {e}"))?;
    let key = keys
        .next()
        .ok_or_else(|| "В armor-блоке нет GPG-ключа".to_string())?
        .map_err(|e| format!("Не удалось разобрать GPG-ключ: {e}"))?;
    if keys.next().is_some() {
        return Err("Ожидается один GPG-ключ; вставлено несколько".to_string());
    }
    key.verify_bindings()
        .map_err(|e| format!("Некорректные самоподписи GPG-ключа: {e}"))?;

    let armored = key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| format!("Не удалось нормализовать GPG-ключ: {e}"))?;
    let info = key_info(&key);
    Ok(ParsedPublicKey { armored, info, key })
}

fn key_info(key: &SignedPublicKey) -> GpgKeyInfo {
    let fingerprint_hex = key.fingerprint().to_string().to_ascii_lowercase();
    let fingerprint = format_fingerprint(&fingerprint_hex);
    let mut primary_uid = None;
    let mut other_uids = Vec::new();
    for user in &key.details.users {
        let Some(uid) = user.id.as_str() else {
            continue;
        };
        if user.is_primary() && primary_uid.is_none() {
            primary_uid = Some(uid.to_owned());
        } else {
            other_uids.push(uid.to_owned());
        }
    }
    let mut user_ids: Vec<String> = primary_uid.into_iter().collect();
    user_ids.extend(other_uids);

    let created_ts = key.created_at().as_secs();
    let expires_ts = key_expiration_seconds(key);
    GpgKeyInfo {
        fingerprint,
        fingerprint_hex,
        user_ids,
        algorithm: algorithm_name(key.algorithm()),
        created: format_date(u64::from(created_ts)),
        expires: expires_ts.map(format_date),
    }
}

fn key_expiration_seconds(key: &SignedPublicKey) -> Option<u64> {
    let mut latest: Option<(u32, Option<u32>)> = None;
    let signatures = key.details.direct_signatures.iter().chain(
        key.details
            .users
            .iter()
            .flat_map(|user| user.signatures.iter()),
    );
    for signature in signatures {
        let Some(expiration) = signature.key_expiration_time() else {
            continue;
        };
        let created = signature
            .created()
            .map_or_else(|| key.created_at().as_secs(), Timestamp::as_secs);
        if latest.is_none_or(|(previous, _)| created >= previous) {
            latest = Some((created, expiration.as_secs()));
        }
    }
    let (_, duration) = latest?;
    duration.map(|secs| u64::from(key.created_at().as_secs()) + u64::from(secs))
}

fn algorithm_name(algorithm: PublicKeyAlgorithm) -> String {
    match algorithm {
        PublicKeyAlgorithm::RSA => "RSA",
        PublicKeyAlgorithm::RSAEncrypt => "RSA (encrypt)",
        PublicKeyAlgorithm::RSASign => "RSA (sign)",
        PublicKeyAlgorithm::ElgamalEncrypt => "Elgamal (encrypt)",
        PublicKeyAlgorithm::DSA => "DSA",
        PublicKeyAlgorithm::ECDH => "ECDH",
        PublicKeyAlgorithm::ECDSA => "ECDSA",
        PublicKeyAlgorithm::Elgamal => "Elgamal",
        PublicKeyAlgorithm::DiffieHellman => "Diffie-Hellman",
        PublicKeyAlgorithm::EdDSALegacy => "EdDSA (legacy)",
        PublicKeyAlgorithm::X25519 => "X25519",
        PublicKeyAlgorithm::X448 => "X448",
        PublicKeyAlgorithm::Ed25519 => "Ed25519",
        PublicKeyAlgorithm::Ed448 => "Ed448",
        PublicKeyAlgorithm::Unknown(value) => return format!("unknown({value})"),
        other => return format!("{other:?}"),
    }
    .to_string()
}

fn format_date(seconds: u64) -> String {
    let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
    let formatted =
        gix::date::Time { seconds, offset: 0 }.format_or_unix(gix::date::time::format::ISO8601);
    formatted.chars().take(10).collect()
}

/// Форматирует hex-fingerprint в стандартные группы по 4 символа.
#[must_use]
pub fn format_fingerprint(hex: &str) -> String {
    let mut out = String::with_capacity(hex.len() + hex.len() / 4);
    for (index, ch) in hex.to_ascii_uppercase().chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Набор доверенных ключей всех пользователей.
#[derive(Debug, Default)]
pub struct KeyRing {
    keys: Vec<TrustedKey>,
}

#[derive(Debug)]
struct TrustedKey {
    owner: String,
    fingerprint: String,
    uid: Option<String>,
    key: SignedPublicKey,
}

impl KeyRing {
    /// Строит набор доверенных ключей из сохранённых ключей пользователей.
    /// Нечитаемые/устаревшие записи пропускаются, чтобы одна битая запись
    /// в БД не ломала просмотр истории.
    #[must_use]
    pub fn from_users(users: &[User]) -> Self {
        let mut keys = Vec::new();
        for user in users {
            for raw in &user.gpg_keys {
                match parse_public_key(raw) {
                    Ok(parsed) => {
                        let uid = parsed.info.primary_uid().map(ToOwned::to_owned);
                        keys.push(TrustedKey {
                            owner: user.username.clone(),
                            fingerprint: parsed.info.fingerprint,
                            uid,
                            key: parsed.key,
                        });
                    }
                    Err(error) => {
                        tracing::warn!(
                            "Skipping invalid GPG key for user '{}': {}",
                            user.username,
                            error
                        );
                    }
                }
            }
        }
        Self { keys }
    }

    /// Проверяет detached-подпись коммита по всем сохранённым ключам.
    #[must_use]
    pub fn verify(&self, signature: &CommitSignature) -> SignatureStatus {
        let (detached, _headers) = match DetachedSignature::from_string(&signature.armor) {
            Ok(sig) => sig,
            Err(error) => {
                return SignatureStatus::Invalid {
                    reason: format!("не удалось разобрать подпись: {error}"),
                };
            }
        };

        let mut issuer_known = false;
        for trusted in &self.keys {
            if signature_matches_key(&detached, trusted) {
                issuer_known = true;
            }
            if verify_against_key(&detached, &trusted.key, &signature.signed_data) {
                return SignatureStatus::Valid {
                    owner: trusted.owner.clone(),
                    fingerprint: trusted.fingerprint.clone(),
                    uid: trusted.uid.clone(),
                };
            }
        }

        if issuer_known {
            SignatureStatus::Invalid {
                reason: "криптографическая проверка подписи не прошла".to_string(),
            }
        } else {
            SignatureStatus::Unknown {
                signer: signature_signer_label(&detached),
            }
        }
    }
}

fn verify_against_key(signature: &DetachedSignature, key: &SignedPublicKey, data: &[u8]) -> bool {
    if signature.verify(key, data).is_ok() {
        return true;
    }
    key.public_subkeys
        .iter()
        .any(|subkey| signature.verify(subkey, data).is_ok())
}

fn signature_matches_key(signature: &DetachedSignature, trusted: &TrustedKey) -> bool {
    let primary_fp = trusted.key.fingerprint();
    if identity_matches(
        &signature.signature,
        &primary_fp,
        trusted.key.legacy_key_id(),
    ) {
        return true;
    }
    trusted.key.public_subkeys.iter().any(|subkey| {
        let subkey_fp = subkey.fingerprint();
        identity_matches(&signature.signature, &subkey_fp, subkey.legacy_key_id())
    })
}

fn identity_matches(signature: &Signature, fingerprint: &Fingerprint, key_id: KeyId) -> bool {
    let issuer_ids = signature.issuer_key_id();
    let issuer_fps = signature.issuer_fingerprint();
    if issuer_ids.is_empty() && issuer_fps.is_empty() {
        return false;
    }
    issuer_ids.contains(&&key_id) || issuer_fps.contains(&fingerprint)
}

fn signature_signer_label(signature: &DetachedSignature) -> Option<String> {
    if let Some(fingerprint) = signature.signature.issuer_fingerprint().first() {
        return Some(format_fingerprint(&fingerprint.to_string()));
    }
    signature
        .signature
        .issuer_key_id()
        .first()
        .map(|key_id| key_id.to_string().to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBLIC_KEY: &str = include_str!("../tests/fixtures/gpg_test_key.asc");
    const TEST_SIGNATURE: &str = include_str!("../tests/fixtures/gpg_test_msg.sig");
    const TEST_MESSAGE: &[u8] = b"hello\n";
    const SUBKEY_PUBLIC_KEY: &str = include_str!("../tests/fixtures/gpg_subkey_public.asc");
    const SUBKEY_SIGNATURE: &str = include_str!("../tests/fixtures/gpg_subkey_msg.sig");
    const SUBKEY_MESSAGE: &[u8] = b"subkey message\n";

    #[test]
    fn parses_public_key_and_extracts_metadata() {
        let parsed = parse_public_key(TEST_PUBLIC_KEY).unwrap();
        assert_eq!(
            parsed.info.fingerprint_hex,
            "b7d125cd853015b6298934d73412b8c31c7df3df"
        );
        assert_eq!(
            parsed.info.fingerprint,
            "B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF"
        );
        assert_eq!(parsed.info.user_ids, vec!["Test User <test@example.com>"]);
        assert_eq!(parsed.info.algorithm, "EdDSA (legacy)");
        assert!(parsed.info.created.starts_with("2026-"));
        assert!(parsed.info.expires.is_none());
        assert!(parsed.armored.contains(PUBLIC_KEY_MARKER));
    }

    #[test]
    fn rejects_invalid_and_private_keys() {
        assert!(parse_public_key("").is_err());
        assert!(parse_public_key("not a key").is_err());
        assert!(
            parse_public_key(
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----"
            )
            .unwrap_err()
            .contains("Приватный")
        );
        let garbage = format!("{PUBLIC_KEY_MARKER}\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----");
        assert!(parse_public_key(&garbage).is_err());
    }

    #[test]
    fn rejects_multiple_keys_in_one_block() {
        let two = format!("{TEST_PUBLIC_KEY}\n{TEST_PUBLIC_KEY}");
        // Два armor-блока подряд: второй блок не является частью первого ключа.
        assert!(parse_public_key(&two).is_err());
    }

    #[test]
    fn verifies_signature_by_trusted_key() {
        let parsed = parse_public_key(TEST_PUBLIC_KEY).unwrap();
        let users = vec![User {
            username: "alice".to_string(),
            password_hash: String::new(),
            public_keys: Vec::new(),
            gpg_keys: vec![parsed.armored],
            is_admin: false,
        }];
        let ring = KeyRing::from_users(&users);
        let status = ring.verify(&CommitSignature {
            armor: TEST_SIGNATURE.to_string(),
            signed_data: TEST_MESSAGE.to_vec(),
        });
        match status {
            SignatureStatus::Valid {
                owner,
                fingerprint,
                uid,
            } => {
                assert_eq!(owner, "alice");
                assert!(fingerprint.starts_with("B7D1"));
                assert_eq!(uid.as_deref(), Some("Test User <test@example.com>"));
            }
            other => panic!("expected valid signature, got {other:?}"),
        }
    }

    #[test]
    fn verifies_signature_made_by_signing_subkey() {
        let parsed = parse_public_key(SUBKEY_PUBLIC_KEY).unwrap();
        assert_eq!(
            parsed.info.fingerprint_hex,
            "56b634457bacecd6fdd63986a52213e8ebe888b3"
        );
        assert_eq!(parsed.info.user_ids, vec!["Sub User <sub@example.com>"]);

        let users = vec![User {
            username: "bob".to_string(),
            password_hash: String::new(),
            public_keys: Vec::new(),
            gpg_keys: vec![parsed.armored],
            is_admin: false,
        }];
        let ring = KeyRing::from_users(&users);
        let status = ring.verify(&CommitSignature {
            armor: SUBKEY_SIGNATURE.to_string(),
            signed_data: SUBKEY_MESSAGE.to_vec(),
        });
        match status {
            SignatureStatus::Valid {
                owner,
                fingerprint,
                uid,
            } => {
                assert_eq!(owner, "bob");
                assert!(fingerprint.starts_with("56B6"));
                assert_eq!(uid.as_deref(), Some("Sub User <sub@example.com>"));
            }
            other => panic!("expected valid subkey signature, got {other:?}"),
        }

        let tampered = ring.verify(&CommitSignature {
            armor: SUBKEY_SIGNATURE.to_string(),
            signed_data: b"subkey message changed\n".to_vec(),
        });
        assert!(matches!(tampered, SignatureStatus::Invalid { .. }));
    }

    #[test]
    fn detects_invalid_and_unknown_signatures() {
        let parsed = parse_public_key(TEST_PUBLIC_KEY).unwrap();
        let users = vec![User {
            username: "alice".to_string(),
            password_hash: String::new(),
            public_keys: Vec::new(),
            gpg_keys: vec![parsed.armored],
            is_admin: false,
        }];
        let ring = KeyRing::from_users(&users);

        let tampered = ring.verify(&CommitSignature {
            armor: TEST_SIGNATURE.to_string(),
            signed_data: b"hello\n tampered".to_vec(),
        });
        assert!(matches!(tampered, SignatureStatus::Invalid { .. }));

        let empty_ring = KeyRing::default();
        let unknown = empty_ring.verify(&CommitSignature {
            armor: TEST_SIGNATURE.to_string(),
            signed_data: TEST_MESSAGE.to_vec(),
        });
        match unknown {
            SignatureStatus::Unknown { signer } => {
                assert!(signer.is_some());
            }
            other => panic!("expected unknown signature, got {other:?}"),
        }

        let corrupted = ring.verify(&CommitSignature {
            armor: "not a signature".to_string(),
            signed_data: TEST_MESSAGE.to_vec(),
        });
        assert!(matches!(corrupted, SignatureStatus::Invalid { .. }));
    }

    #[test]
    fn formats_fingerprints_in_groups() {
        assert_eq!(
            format_fingerprint("b7d125cd853015b6298934d73412b8c31c7df3df"),
            "B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF"
        );
    }
}
