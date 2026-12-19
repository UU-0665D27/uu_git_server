//! OpenPGP-ключи пользователей и проверка GPG-подписей коммитов.
//!
//! Ключи хранятся в MongoDB как нормализованные ASCII-armored публичные ключи,
//! а разбор, метаданные и криптографическая проверка выполняются в процессе
//! через `pgp` (rPGP), без запуска `gpg`/`git`.
//!
//! Для OpenPGP/LibrePGP v5 (`GnuPG` 2.4+) используется временный разбор в
//! подмодуле [`v5`], пока rPGP не поддерживает v5-ключи и подписи.

mod keyserver;
mod v5;

use crate::auth::User;
use pgp::{
    composed::{ArmorOptions, Deserializable, DetachedSignature, SignedPublicKey},
    crypto::public_key::PublicKeyAlgorithm,
    packet::Signature,
    types::{Fingerprint, KeyDetails, KeyId, Timestamp},
};
use ssh_key::{HashAlg, PublicKey as SshPublicKey, SshSig};

pub use keyserver::{FetchedKey, load_saved_keys, lookup_key, queue_key_lookup, save_fetched_key};

/// Максимальный размер принимаемого armored-ключа.
const MAX_KEY_BYTES: usize = 64 * 1024;
const PUBLIC_KEY_MARKER: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PUBLIC_KEY_END_MARKER: &str = "-----END PGP PUBLIC KEY BLOCK-----";
const PRIVATE_KEY_MARKER: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
const SSH_SIGNATURE_MARKER: &str = "-----BEGIN SSH SIGNATURE-----";
const SSH_SIGNATURE_NAMESPACE: &str = "git";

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
    key: ParsedKey,
}

#[derive(Debug)]
enum ParsedKey {
    Rpgp(SignedPublicKey),
    V5(v5::V5PublicKey),
}

impl ParsedPublicKey {
    /// Относится ли ключ (сам или его подключ) к указанному отправителю подписи.
    fn matches_signer(&self, signer: &SignerId) -> bool {
        match &self.key {
            ParsedKey::Rpgp(key) => {
                let primary_fp = key.fingerprint().to_string().to_ascii_lowercase();
                let primary_key_id = key.legacy_key_id().to_string().to_ascii_uppercase();
                if signer.matches(&primary_fp, &primary_key_id) {
                    return true;
                }
                key.public_subkeys.iter().any(|subkey| {
                    let fingerprint = subkey.fingerprint().to_string().to_ascii_lowercase();
                    let key_id = subkey.legacy_key_id().to_string().to_ascii_uppercase();
                    signer.matches(&fingerprint, &key_id)
                })
            }
            ParsedKey::V5(key) => {
                key.matches_signer(signer.fingerprint.as_deref(), signer.key_id.as_deref())
            }
        }
    }

    /// Идентификаторы ключа и всех его подключей для поиска сохранённого
    /// keyserver-ключа: fingerprint и key id в нижнем регистре.
    fn lookup_terms(&self) -> Vec<String> {
        let mut terms: Vec<String> = Vec::new();
        let mut push = |value: String| {
            let value = value.to_ascii_lowercase();
            if !terms.contains(&value) {
                terms.push(value);
            }
        };
        match &self.key {
            ParsedKey::Rpgp(key) => {
                push(key.fingerprint().to_string());
                push(key.legacy_key_id().to_string());
                for subkey in &key.public_subkeys {
                    push(subkey.fingerprint().to_string());
                    push(subkey.legacy_key_id().to_string());
                }
            }
            ParsedKey::V5(key) => {
                for term in key.lookup_terms() {
                    push(term);
                }
            }
        }
        terms
    }
}

/// Выделяет отдельные armor-блоки публичных ключей из ответа keyserver'а.
fn public_key_blocks(input: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut rest = input;
    while let Some(start) = rest.find(PUBLIC_KEY_MARKER) {
        let after_start = &rest[start..];
        let Some(end_offset) = after_start.find(PUBLIC_KEY_END_MARKER) else {
            break;
        };
        let end = end_offset + PUBLIC_KEY_END_MARKER.len();
        blocks.push(&after_start[..end]);
        rest = &after_start[end..];
    }
    blocks
}

/// Подпись коммита, извлечённая из объекта коммита.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSignature {
    /// ASCII-armored detached-подпись из заголовка `gpgsig`.
    pub armor: String,
    /// Точные байты коммита, покрытые подписью (без строки `gpgsig`).
    pub signed_data: Vec<u8>,
}

/// Идентификатор ключа, которым сделана подпись.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignerId {
    /// Полный fingerprint в нижнем регистре (hex), если он есть в подписи.
    pub fingerprint: Option<String>,
    /// Key ID (16 hex-символов, верхний регистр), если он есть в подписи.
    pub key_id: Option<String>,
}

impl SignerId {
    /// Совпадает ли идентификатор с fingerprint/key id конкретного ключа.
    #[must_use]
    pub fn matches(&self, fingerprint_hex: &str, key_id: &str) -> bool {
        self.fingerprint
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(fingerprint_hex))
            || self
                .key_id
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(key_id))
    }

    /// Человекочитаемая метка (formatted fingerprint или key id).
    #[must_use]
    pub fn display(&self) -> Option<String> {
        self.fingerprint
            .as_deref()
            .map(format_fingerprint)
            .or_else(|| self.key_id.clone())
    }

    /// Значения, по которым можно искать ключ на keyserver.
    #[must_use]
    pub fn lookup_terms(&self) -> Vec<&str> {
        self.fingerprint
            .as_deref()
            .into_iter()
            .chain(self.key_id.as_deref())
            .collect()
    }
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
    /// Ключ найден (на keyserver или внутри SSH-подписи) и подпись верна,
    /// но ключ не добавлен ни одним пользователем и потому не доверен платформе.
    KnownUntrusted {
        /// Fingerprint ключа (отформатированный для `OpenPGP` или SHA256 для SSH).
        fingerprint: String,
        /// Основной User ID ключа, если он есть.
        uid: Option<String>,
        /// Откуда взят ключ: URL keyserver'а или `SSH-подпись`.
        source: String,
    },
    /// Подпись сделана ключом, которого нет у зарегистрированных пользователей.
    Unknown {
        /// Fingerprint или Key ID из подписи, если его удалось извлечь.
        signer: Option<String>,
    },
    /// Ключ для подписи ещё загружается в фоне с keyserver'ов.
    Pending {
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

    if let Ok(raw) = v5::dearmor(trimmed)
        && v5::is_v5_public_key(&raw)
    {
        return parse_v5_public_key(&raw);
    }

    let (mut keys, _headers) = SignedPublicKey::from_string_many(trimmed)
        .map_err(|e| format!("Не удалось разобрать GPG-ключ: {e}"))?;
    let key = keys
        .next()
        .ok_or_else(|| {
            "В armor-блоке нет поддерживаемого GPG-ключа (возможно, версия ключа не поддерживается)"
                .to_string()
        })?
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
    Ok(ParsedPublicKey {
        armored,
        info,
        key: ParsedKey::Rpgp(key),
    })
}

fn parse_v5_public_key(raw: &[u8]) -> Result<ParsedPublicKey, String> {
    let key = v5::V5PublicKey::parse(raw)?;
    let fingerprint_hex = key.fingerprint_hex();
    let info = GpgKeyInfo {
        fingerprint: format_fingerprint(&fingerprint_hex),
        fingerprint_hex,
        user_ids: key.user_ids().to_vec(),
        algorithm: "Ed448".to_string(),
        created: format_date(u64::from(key.created())),
        expires: key.expires().map(format_date),
    };
    Ok(ParsedPublicKey {
        armored: v5::armor_public_key(raw),
        info,
        key: ParsedKey::V5(key),
    })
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

/// Набор доверенных ключей всех пользователей и временных ключей из keyserver'ов.
#[derive(Debug, Default)]
pub struct KeyRing {
    keys: Vec<TrustedKey>,
    untrusted_keys: Vec<UntrustedKey>,
    ssh_keys: Vec<TrustedSshKey>,
}

#[derive(Debug)]
struct TrustedKey {
    owner: String,
    fingerprint: String,
    uid: Option<String>,
    key: ParsedKey,
}

#[derive(Debug)]
struct UntrustedKey {
    fingerprint: String,
    uid: Option<String>,
    source: String,
    key: ParsedKey,
}

#[derive(Debug)]
struct TrustedSshKey {
    owner: String,
    fingerprint: String,
    key: SshPublicKey,
}

enum ParsedSignature {
    Rpgp(DetachedSignature),
    V5(v5::V5Signature),
}

impl KeyRing {
    /// Строит набор доверенных ключей из сохранённых ключей пользователей.
    /// Нечитаемые/устаревшие записи пропускаются, чтобы одна битая запись
    /// в БД не ломала просмотр истории.
    #[must_use]
    pub fn from_users(users: &[User]) -> Self {
        let mut keys = Vec::new();
        let mut ssh_keys = Vec::new();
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
            for raw in &user.public_keys {
                match SshPublicKey::from_openssh(raw) {
                    Ok(key) => ssh_keys.push(TrustedSshKey {
                        owner: user.username.clone(),
                        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                        key,
                    }),
                    Err(error) => {
                        tracing::warn!(
                            "Skipping invalid SSH key for user '{}': {}",
                            user.username,
                            error
                        );
                    }
                }
            }
        }
        Self {
            keys,
            untrusted_keys: Vec::new(),
            ssh_keys,
        }
    }

    /// Добавляет ключ, найденный на keyserver'е, как известный, но не доверенный.
    ///
    /// В ответе keyserver'а может быть несколько armor-блоков; берётся тот,
    /// который относится к отправителю подписи. Возвращает `true`, если ключ
    /// добавлен.
    pub fn add_keyserver_key(&mut self, response: &str, source: &str, signer: &SignerId) -> bool {
        for block in public_key_blocks(response) {
            let Ok(parsed) = parse_public_key(block) else {
                continue;
            };
            if !parsed.matches_signer(signer) {
                continue;
            }
            return self.push_untrusted_key(parsed, source);
        }
        false
    }

    /// Добавляет ключ, ранее сохранённый в MongoDB после загрузки с keyserver'а.
    /// Ключ остаётся недоверенным; уже известные ключи пропускаются.
    pub fn add_saved_key(&mut self, response: &str, source: &str) -> bool {
        for block in public_key_blocks(response) {
            let Ok(parsed) = parse_public_key(block) else {
                continue;
            };
            if self.push_untrusted_key(parsed, source) {
                return true;
            }
        }
        false
    }

    fn push_untrusted_key(&mut self, parsed: ParsedPublicKey, source: &str) -> bool {
        let fingerprint = parsed.info.fingerprint.clone();
        if self.keys.iter().any(|key| key.fingerprint == fingerprint)
            || self
                .untrusted_keys
                .iter()
                .any(|key| key.fingerprint == fingerprint)
        {
            return false;
        }
        let uid = parsed.info.primary_uid().map(ToOwned::to_owned);
        self.untrusted_keys.push(UntrustedKey {
            fingerprint,
            uid,
            source: source.to_string(),
            key: parsed.key,
        });
        true
    }

    /// Возвращает идентификатор отправителя, которого нет среди известных ключей
    /// (доверенных или уже подтянутых с keyserver'а), для поиска на keyserver'ах.
    #[must_use]
    pub fn unresolved_signer(&self, signature: &CommitSignature) -> Option<SignerId> {
        if is_ssh_signature(&signature.armor) {
            return None;
        }
        let detached = parse_detached_signature(&signature.armor).ok()?;
        if self
            .keys
            .iter()
            .any(|trusted| parsed_signature_matches_key(&detached, &trusted.key))
            || self
                .untrusted_keys
                .iter()
                .any(|untrusted| parsed_signature_matches_key(&detached, &untrusted.key))
        {
            return None;
        }
        signature_issuer(&detached)
    }

    /// Проверяет detached-подпись коммита по всем сохранённым ключам.
    #[must_use]
    pub fn verify(&self, signature: &CommitSignature) -> SignatureStatus {
        if is_ssh_signature(&signature.armor) {
            return self.verify_ssh_signature(signature);
        }
        let detached = match parse_detached_signature(&signature.armor) {
            Ok(sig) => sig,
            Err(error) => {
                return SignatureStatus::Invalid { reason: error };
            }
        };

        let mut issuer_known = false;
        for trusted in &self.keys {
            if parsed_signature_matches_key(&detached, &trusted.key) {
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
        for untrusted in &self.untrusted_keys {
            if parsed_signature_matches_key(&detached, &untrusted.key) {
                issuer_known = true;
            }
            if verify_against_key(&detached, &untrusted.key, &signature.signed_data) {
                return SignatureStatus::KnownUntrusted {
                    fingerprint: untrusted.fingerprint.clone(),
                    uid: untrusted.uid.clone(),
                    source: untrusted.source.clone(),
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

    fn verify_ssh_signature(&self, signature: &CommitSignature) -> SignatureStatus {
        let parsed = match SshSig::from_pem(signature.armor.trim()) {
            Ok(parsed) => parsed,
            Err(error) => {
                return SignatureStatus::Invalid {
                    reason: format!("не удалось разобрать SSH-подпись: {error}"),
                };
            }
        };
        let embedded = parsed.public_key();
        if let Some(trusted) = self
            .ssh_keys
            .iter()
            .find(|trusted| trusted.key.key_data() == embedded)
        {
            return match trusted.key.verify(
                SSH_SIGNATURE_NAMESPACE,
                &signature.signed_data,
                &parsed,
            ) {
                Ok(()) => SignatureStatus::Valid {
                    owner: trusted.owner.clone(),
                    fingerprint: trusted.fingerprint.clone(),
                    uid: None,
                },
                Err(error) => SignatureStatus::Invalid {
                    reason: format!("SSH-подпись не прошла проверку: {error}"),
                },
            };
        }

        let fingerprint = embedded.fingerprint(HashAlg::Sha256).to_string();
        let public_key = SshPublicKey::from(embedded.clone());
        match public_key.verify(SSH_SIGNATURE_NAMESPACE, &signature.signed_data, &parsed) {
            Ok(()) => SignatureStatus::KnownUntrusted {
                fingerprint,
                uid: None,
                source: "SSH-подпись".to_string(),
            },
            Err(error) => SignatureStatus::Invalid {
                reason: format!("SSH-подпись не прошла проверку: {error}"),
            },
        }
    }
}

fn is_ssh_signature(armor: &str) -> bool {
    armor.trim_start().starts_with(SSH_SIGNATURE_MARKER)
}

fn parse_detached_signature(armor: &str) -> Result<ParsedSignature, String> {
    if let Some(result) = v5::try_parse_v5_detached_signature(armor) {
        let signature = result.map_err(|e| format!("не удалось разобрать подпись: {e}"))?;
        return Ok(ParsedSignature::V5(signature));
    }
    let (detached, _headers) = DetachedSignature::from_string(armor)
        .map_err(|error| format!("не удалось разобрать подпись: {error}"))?;
    Ok(ParsedSignature::Rpgp(detached))
}

fn verify_against_key(signature: &ParsedSignature, key: &ParsedKey, data: &[u8]) -> bool {
    match (signature, key) {
        (ParsedSignature::Rpgp(signature), ParsedKey::Rpgp(key)) => {
            verify_against_rpgp_key(signature, key, data)
        }
        (ParsedSignature::V5(signature), ParsedKey::V5(key)) => {
            key.verify_detached(signature, data)
        }
        _ => false,
    }
}

fn verify_against_rpgp_key(
    signature: &DetachedSignature,
    key: &SignedPublicKey,
    data: &[u8],
) -> bool {
    if signature.verify(key, data).is_ok() {
        return true;
    }
    key.public_subkeys
        .iter()
        .any(|subkey| signature.verify(subkey, data).is_ok())
}

fn parsed_signature_matches_key(signature: &ParsedSignature, key: &ParsedKey) -> bool {
    match (signature, key) {
        (ParsedSignature::Rpgp(signature), ParsedKey::Rpgp(key)) => {
            rpgp_signature_matches_key(signature, key)
        }
        (ParsedSignature::V5(signature), ParsedKey::V5(key)) => key.matches_issuer(signature),
        _ => false,
    }
}

fn rpgp_signature_matches_key(signature: &DetachedSignature, key: &SignedPublicKey) -> bool {
    let primary_fp = key.fingerprint();
    if identity_matches(&signature.signature, &primary_fp, key.legacy_key_id()) {
        return true;
    }
    key.public_subkeys.iter().any(|subkey| {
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

fn signature_issuer(signature: &ParsedSignature) -> Option<SignerId> {
    let (fingerprint, key_id) = match signature {
        ParsedSignature::Rpgp(signature) => (
            signature
                .signature
                .issuer_fingerprint()
                .first()
                .map(|fingerprint| fingerprint.to_string().to_ascii_lowercase()),
            signature
                .signature
                .issuer_key_id()
                .first()
                .map(|key_id| key_id.to_string().to_ascii_uppercase()),
        ),
        ParsedSignature::V5(signature) => (
            signature.issuer_fingerprint_hex(),
            signature.issuer_key_id_hex(),
        ),
    };
    if fingerprint.is_none() && key_id.is_none() {
        return None;
    }
    Some(SignerId {
        fingerprint,
        key_id,
    })
}

fn signature_signer_label(signature: &ParsedSignature) -> Option<String> {
    signature_issuer(signature).and_then(|issuer| issuer.display())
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
    const V5_USER_PUBLIC_KEY: &str = include_str!("../tests/fixtures/gpg_v5_user_key.asc");
    const V5_USER_SUBKEY_SIGNATURE: &str = include_str!("../tests/fixtures/gpg_v5_subkey_msg.sig");
    const V5_USER_SUBKEY_MESSAGE: &[u8] = b"v5 subkey message\n";
    const V5_PUBLIC_KEY: &str = include_str!("../tests/fixtures/gpg_v5_key.asc");
    const V5_SIGNATURE: &str = include_str!("../tests/fixtures/gpg_v5_msg.sig");
    const V5_MESSAGE: &[u8] = b"hello v5\n";

    fn user_with_key(username: &str, key: String) -> User {
        User {
            username: username.to_string(),
            password_hash: String::new(),
            public_keys: Vec::new(),
            gpg_keys: vec![key],
            is_admin: false,
        }
    }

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
    fn parses_v5_public_key_from_gnupg() {
        let parsed = parse_public_key(V5_USER_PUBLIC_KEY).unwrap();
        assert_eq!(
            parsed.info.fingerprint_hex,
            "a1263ee230970573e215ccbcd5754bbf639cb9b3e4a5a3e82fa1b02124769f23"
        );
        assert_eq!(
            parsed.info.fingerprint,
            "A126 3EE2 3097 0573 E215 CCBC D575 4BBF 639C B9B3 E4A5 A3E8 2FA1 B021 2476 9F23"
        );
        assert_eq!(parsed.info.user_ids.len(), 6);
        assert_eq!(
            parsed.info.user_ids[0],
            "UU (https://w2g.tv/?r=updnoxxpx3eazorhmp)"
        );
        assert_eq!(parsed.info.algorithm, "Ed448");
        assert_eq!(parsed.info.created, "2026-03-22");
        assert!(parsed.info.expires.is_none());
        assert!(parsed.armored.contains(PUBLIC_KEY_MARKER));

        let reparsed = parse_public_key(&parsed.armored).unwrap();
        assert_eq!(reparsed.info.fingerprint_hex, parsed.info.fingerprint_hex);

        let mut corrupted = V5_USER_PUBLIC_KEY.replacen("mEkF", "mEkG", 1);
        assert_ne!(corrupted, V5_USER_PUBLIC_KEY);
        corrupted = corrupted.replace("AytlcQ", "AytlcR");
        assert!(parse_public_key(&corrupted).is_err());
    }

    #[test]
    fn verifies_v5_signature_by_signing_subkey() {
        let parsed = parse_public_key(V5_USER_PUBLIC_KEY).unwrap();
        let users = vec![user_with_key("dave", parsed.armored)];
        let ring = KeyRing::from_users(&users);
        let status = ring.verify(&CommitSignature {
            armor: V5_USER_SUBKEY_SIGNATURE.to_string(),
            signed_data: V5_USER_SUBKEY_MESSAGE.to_vec(),
        });
        match status {
            SignatureStatus::Valid {
                owner,
                fingerprint,
                uid,
            } => {
                assert_eq!(owner, "dave");
                assert_eq!(
                    fingerprint,
                    "A126 3EE2 3097 0573 E215 CCBC D575 4BBF 639C B9B3 E4A5 A3E8 2FA1 B021 2476 9F23"
                );
                assert_eq!(
                    uid.as_deref(),
                    Some("UU (https://w2g.tv/?r=updnoxxpx3eazorhmp)")
                );
            }
            other => panic!("expected valid v5 subkey signature, got {other:?}"),
        }

        let tampered = ring.verify(&CommitSignature {
            armor: V5_USER_SUBKEY_SIGNATURE.to_string(),
            signed_data: b"v5 subkey message changed\n".to_vec(),
        });
        assert!(matches!(tampered, SignatureStatus::Invalid { .. }));
    }

    #[test]
    fn verifies_v5_ed448_signature() {
        let parsed = parse_public_key(V5_PUBLIC_KEY).unwrap();
        assert_eq!(
            parsed.info.fingerprint_hex,
            "1a1cc5df096bbafeaa188857db9427ccb0cf44b0b290cdc11548049f55ec632a"
        );
        assert_eq!(parsed.info.user_ids, vec!["V5 Test <v5@example.com>"]);
        assert_eq!(parsed.info.algorithm, "Ed448");

        let users = vec![user_with_key("carol", parsed.armored)];
        let ring = KeyRing::from_users(&users);
        let status = ring.verify(&CommitSignature {
            armor: V5_SIGNATURE.to_string(),
            signed_data: V5_MESSAGE.to_vec(),
        });
        match status {
            SignatureStatus::Valid {
                owner,
                fingerprint,
                uid,
            } => {
                assert_eq!(owner, "carol");
                assert!(fingerprint.starts_with("1A1C"));
                assert_eq!(uid.as_deref(), Some("V5 Test <v5@example.com>"));
            }
            other => panic!("expected valid v5 signature, got {other:?}"),
        }

        let tampered = ring.verify(&CommitSignature {
            armor: V5_SIGNATURE.to_string(),
            signed_data: b"hello v5 changed\n".to_vec(),
        });
        assert!(matches!(tampered, SignatureStatus::Invalid { .. }));

        let unknown = KeyRing::default().verify(&CommitSignature {
            armor: V5_SIGNATURE.to_string(),
            signed_data: V5_MESSAGE.to_vec(),
        });
        match unknown {
            SignatureStatus::Unknown { signer } => {
                assert_eq!(
                    signer.as_deref(),
                    Some(
                        "1A1C C5DF 096B BAFE AA18 8857 DB94 27CC B0CF 44B0 B290 CDC1 1548 049F 55EC 632A"
                    )
                );
            }
            other => panic!("expected unknown v5 signature, got {other:?}"),
        }

        let corrupted = ring.verify(&CommitSignature {
            armor: V5_SIGNATURE.replace("iKkF", "iKkG"),
            signed_data: V5_MESSAGE.to_vec(),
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

    const SSH_SIGNATURE: &str = include_str!("../tests/fixtures/ssh_sig_commit.sig");
    const SSH_SIGNED_DATA: &[u8] = include_bytes!("../tests/fixtures/ssh_sig_commit.signed");
    const SSH_PUBLIC_KEY: &str = include_str!("../tests/fixtures/ssh_sig_commit.pub");

    #[test]
    fn verifies_ssh_signature_by_trusted_user_key() {
        let users = vec![User {
            username: "eve".to_string(),
            password_hash: String::new(),
            public_keys: vec![SSH_PUBLIC_KEY.to_string()],
            gpg_keys: Vec::new(),
            is_admin: false,
        }];
        let ring = KeyRing::from_users(&users);
        let signature = CommitSignature {
            armor: SSH_SIGNATURE.to_string(),
            signed_data: SSH_SIGNED_DATA.to_vec(),
        };
        assert!(ring.unresolved_signer(&signature).is_none());
        match ring.verify(&signature) {
            SignatureStatus::Valid {
                owner,
                fingerprint,
                uid,
            } => {
                assert_eq!(owner, "eve");
                assert_eq!(
                    fingerprint,
                    "SHA256:EYcjltcfKB3+pxRX5ZAOEI6gtJkJOX0l+qT6v22B9+I"
                );
                assert!(uid.is_none());
            }
            other => panic!("expected valid SSH signature, got {other:?}"),
        }
    }

    #[test]
    fn marks_ssh_signature_from_unknown_key_as_known_untrusted() {
        let ring = KeyRing::default();
        let signature = CommitSignature {
            armor: SSH_SIGNATURE.to_string(),
            signed_data: SSH_SIGNED_DATA.to_vec(),
        };
        assert!(ring.unresolved_signer(&signature).is_none());
        match ring.verify(&signature) {
            SignatureStatus::KnownUntrusted {
                fingerprint,
                uid,
                source,
            } => {
                assert_eq!(
                    fingerprint,
                    "SHA256:EYcjltcfKB3+pxRX5ZAOEI6gtJkJOX0l+qT6v22B9+I"
                );
                assert!(uid.is_none());
                assert_eq!(source, "SSH-подпись");
            }
            other => panic!("expected known-untrusted SSH signature, got {other:?}"),
        }
    }

    #[test]
    fn invalid_ssh_signature_has_short_reason() {
        let ring = KeyRing::default();
        let tampered = ring.verify(&CommitSignature {
            armor: SSH_SIGNATURE.to_string(),
            signed_data: b"tampered\n".to_vec(),
        });
        match tampered {
            SignatureStatus::Invalid { reason } => {
                assert!(reason.starts_with("SSH-подпись не прошла проверку"));
                assert!(reason.len() < 200);
            }
            other => panic!("expected invalid SSH signature, got {other:?}"),
        }
        let corrupted = ring.verify(&CommitSignature {
            armor: "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n".to_string(),
            signed_data: SSH_SIGNED_DATA.to_vec(),
        });
        assert!(matches!(corrupted, SignatureStatus::Invalid { .. }));
    }

    #[test]
    fn keyserver_key_marks_signature_as_known_untrusted() {
        let mut ring = KeyRing::default();
        let signature = CommitSignature {
            armor: TEST_SIGNATURE.to_string(),
            signed_data: TEST_MESSAGE.to_vec(),
        };
        let signer = ring.unresolved_signer(&signature).unwrap();
        assert_eq!(
            signer.fingerprint.as_deref(),
            Some("b7d125cd853015b6298934d73412b8c31c7df3df")
        );
        assert!(ring.add_keyserver_key(TEST_PUBLIC_KEY, "https://keys.example.test", &signer));
        assert!(!ring.add_keyserver_key(TEST_PUBLIC_KEY, "https://keys.example.test", &signer));
        assert!(ring.unresolved_signer(&signature).is_none());
        match ring.verify(&signature) {
            SignatureStatus::KnownUntrusted {
                fingerprint,
                uid,
                source,
            } => {
                assert_eq!(
                    fingerprint,
                    "B7D1 25CD 8530 15B6 2989 34D7 3412 B8C3 1C7D F3DF"
                );
                assert_eq!(uid.as_deref(), Some("Test User <test@example.com>"));
                assert_eq!(source, "https://keys.example.test");
            }
            other => panic!("expected known-untrusted signature, got {other:?}"),
        }

        let tampered = ring.verify(&CommitSignature {
            armor: TEST_SIGNATURE.to_string(),
            signed_data: b"hello\n tampered".to_vec(),
        });
        assert!(matches!(tampered, SignatureStatus::Invalid { .. }));
    }

    #[test]
    fn saved_keyserver_key_is_loaded_as_untrusted() {
        let mut ring = KeyRing::default();
        let signature = CommitSignature {
            armor: SUBKEY_SIGNATURE.to_string(),
            signed_data: SUBKEY_MESSAGE.to_vec(),
        };
        assert!(ring.add_saved_key(SUBKEY_PUBLIC_KEY, "https://keys.example.test"));
        assert!(!ring.add_saved_key(SUBKEY_PUBLIC_KEY, "https://keys.example.test"));
        assert!(ring.unresolved_signer(&signature).is_none());
        match ring.verify(&signature) {
            SignatureStatus::KnownUntrusted {
                fingerprint,
                uid,
                source,
            } => {
                assert!(fingerprint.starts_with("56B6 3445"));
                assert_eq!(uid.as_deref(), Some("Sub User <sub@example.com>"));
                assert_eq!(source, "https://keys.example.test");
            }
            other => panic!("expected known-untrusted saved key signature, got {other:?}"),
        }
    }

    #[test]
    fn collects_lookup_terms_for_primary_and_subkeys() {
        let parsed = parse_public_key(TEST_PUBLIC_KEY).unwrap();
        let terms = parsed.lookup_terms();
        assert!(
            terms
                .iter()
                .any(|term| term == "b7d125cd853015b6298934d73412b8c31c7df3df")
        );
        assert!(terms.iter().any(|term| term == "3412b8c31c7df3df"));

        let subkey = parse_public_key(SUBKEY_PUBLIC_KEY).unwrap();
        assert!(subkey.lookup_terms().len() >= 4);
    }

    #[test]
    fn keyserver_response_selects_matching_armor_block() {
        let mut ring = KeyRing::default();
        let signature = CommitSignature {
            armor: SUBKEY_SIGNATURE.to_string(),
            signed_data: SUBKEY_MESSAGE.to_vec(),
        };
        let signer = ring.unresolved_signer(&signature).unwrap();
        let response = format!("prefix\n{TEST_PUBLIC_KEY}\nmiddle\n{SUBKEY_PUBLIC_KEY}\nsuffix");
        assert_eq!(public_key_blocks(&response).len(), 2);
        assert!(ring.add_keyserver_key(&response, "https://keys.example.test", &signer));
        match ring.verify(&signature) {
            SignatureStatus::KnownUntrusted {
                fingerprint,
                uid,
                source,
            } => {
                assert_eq!(
                    fingerprint,
                    "56B6 3445 7BAC ECD6 FDD6 3986 A522 13E8 EBE8 88B3"
                );
                assert_eq!(uid.as_deref(), Some("Sub User <sub@example.com>"));
                assert_eq!(source, "https://keys.example.test");
            }
            other => panic!("expected known-untrusted subkey signature, got {other:?}"),
        }
    }
}
