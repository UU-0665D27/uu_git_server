//! Временная поддержка OpenPGP/LibrePGP v5 (`GnuPG` 2.4+).
//!
//! rPGP 0.22 не умеет разбирать v5-ключи и проверять v5-подписи, поэтому
//! здесь реализован минимальный разбор v5-пакетов и проверка Ed448-подписей
//! поверх готовых криптопримитивов из `pgp`. Код можно удалить, когда
//! поддержка v5 появится в rPGP.

use std::io::{BufReader, Read};

use base64::{Engine, prelude::BASE64_STANDARD};
use pgp::{
    crypto::{ed448, hash::HashAlgorithm},
    types::Ed448PublicParams,
};

const ED448_ALGORITHM: u8 = 22;
const ED448_OID: [u8; 3] = [0x2b, 0x65, 0x71];
const V5_SIGNATURE_TRAILER: [u8; 6] = [5, 0xff, 0, 0, 0, 0];
const SUBPACKET_ISSUER_KEY_ID: u8 = 16;
const SUBPACKET_SIGNATURE_CREATION_TIME: u8 = 2;
const SUBPACKET_KEY_EXPIRATION_TIME: u8 = 9;
const SUBPACKET_PRIMARY_USER_ID: u8 = 25;
const SUBPACKET_KEY_FLAGS: u8 = 27;
const SUBPACKET_EMBEDDED_SIGNATURE: u8 = 32;
const SUBPACKET_ISSUER_FINGERPRINT: u8 = 33;
const KEY_FLAG_SIGN: u8 = 0x02;

/// Разобранный публичный v5-ключ.
#[derive(Debug)]
pub(super) struct V5PublicKey {
    primary: V5KeyPacket,
    user_ids: Vec<String>,
    subkeys: Vec<V5Subkey>,
    expires: Option<u64>,
}

#[derive(Debug)]
struct V5Subkey {
    key: V5KeyPacket,
    can_sign: bool,
}

#[derive(Debug)]
struct V5KeyPacket {
    body: Vec<u8>,
    fingerprint: [u8; 32],
    key_id: [u8; 8],
    algorithm: u8,
    created: u32,
    ed448: Option<Ed448PublicParams>,
}

#[derive(Debug, Clone)]
pub(super) struct V5Signature {
    sig_type: u8,
    pk_algo: u8,
    hash_algo: u8,
    header: Vec<u8>,
    hash_prefix: [u8; 2],
    mpi_data: Vec<u8>,
    issuer_fingerprints: Vec<[u8; 32]>,
    issuer_key_ids: Vec<[u8; 8]>,
    created: Option<u32>,
    key_expiration: Option<u32>,
    key_flags: Option<u8>,
    primary_user: bool,
    embedded_signatures: Vec<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
}

struct ParsedUser {
    id: String,
    signatures: Vec<Vec<u8>>,
}

struct ParsedSubkey {
    body: Vec<u8>,
    signatures: Vec<Vec<u8>>,
}

/// Декодирует `OpenPGP` ASCII armor в бинарные пакеты.
pub(super) fn dearmor(input: &str) -> Result<Vec<u8>, String> {
    let mut reader = pgp::armor::Dearmor::new(BufReader::new(input.as_bytes()));
    let mut raw = Vec::new();
    reader
        .read_to_end(&mut raw)
        .map_err(|e| format!("Не удалось декодировать armor GPG: {e}"))?;
    if raw.is_empty() {
        return Err("Пустой armor-блок GPG".to_string());
    }
    Ok(raw)
}

/// Проверяет, что первый пакет — публичный ключ версии 5.
pub(super) fn is_v5_public_key(raw: &[u8]) -> bool {
    let Some(&ctb) = raw.first() else {
        return false;
    };
    if ctb & 0x80 == 0 {
        return false;
    }
    let mut pos = 1_usize;
    let header = if ctb & 0x40 != 0 {
        parse_new_packet_header(ctb, raw, &mut pos)
    } else {
        parse_old_packet_header(ctb, raw, &mut pos)
    };
    header.is_ok_and(|(tag, _)| tag == 6) && raw.get(pos) == Some(&5)
}

/// Кодирует бинарный публичный ключ в стандартный ASCII armor с CRC24.
pub(super) fn armor_public_key(raw: &[u8]) -> String {
    let encoded = BASE64_STANDARD.encode(raw);
    let mut out = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    let crc = crc24(raw);
    let crc_bytes = [
        u8::try_from((crc >> 16) & 0xff).unwrap_or(0),
        u8::try_from((crc >> 8) & 0xff).unwrap_or(0),
        u8::try_from(crc & 0xff).unwrap_or(0),
    ];
    out.push('=');
    out.push_str(&BASE64_STANDARD.encode(crc_bytes));
    out.push_str("\n-----END PGP PUBLIC KEY BLOCK-----\n");
    out
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc = 0x00b7_04ce_u32;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }
    crc & 0x00ff_ffff
}

/// Пытается разобрать armored detached-подпись как v5.
///
/// Возвращает `None`, если подпись не v5 (или armor не декодируется) —
/// тогда вызывающий код использует rPGP. Для v5 возвращает результат разбора.
pub(super) fn try_parse_v5_detached_signature(armor: &str) -> Option<Result<V5Signature, String>> {
    let raw = dearmor(armor).ok()?;
    let Ok(packets) = parse_packets(&raw) else {
        return None;
    };
    let first = packets.first()?;
    if first.tag != 2 || first.body.first() != Some(&5) {
        return None;
    }
    if packets.len() != 1 {
        return Some(Err("В подписи GPG должен быть один пакет".to_string()));
    }
    Some(parse_v5_signature(first.body))
}

impl V5PublicKey {
    /// Разбирает бинарные пакеты публичного v5-ключа и проверяет самоподписи.
    pub(super) fn parse(raw: &[u8]) -> Result<Self, String> {
        let packets = parse_packets(raw)?;
        let mut iter = packets.into_iter();
        let first = iter.next().ok_or_else(|| "Пустой GPG-ключ".to_string())?;
        if first.tag != 6 {
            return Err("Первый пакет GPG-ключа должен быть открытым ключом".to_string());
        }
        let primary = parse_key_packet(first.body)?;
        if primary.algorithm != ED448_ALGORITHM || primary.ed448.is_none() {
            return Err(format!(
                "Поддерживаются только v5-ключи Ed448 (алгоритм {}, найден {})",
                ED448_ALGORITHM, primary.algorithm
            ));
        }

        let mut direct_signatures = Vec::new();
        let mut users: Vec<ParsedUser> = Vec::new();
        let mut subkeys: Vec<ParsedSubkey> = Vec::new();
        let mut current_user: Option<ParsedUser> = None;
        let mut current_subkey: Option<ParsedSubkey> = None;

        for packet in iter {
            match packet.tag {
                13 => {
                    flush_current(&mut current_user, &mut users);
                    flush_current(&mut current_subkey, &mut subkeys);
                    let id = String::from_utf8_lossy(packet.body).into_owned();
                    current_user = Some(ParsedUser {
                        id,
                        signatures: Vec::new(),
                    });
                }
                14 => {
                    flush_current(&mut current_user, &mut users);
                    flush_current(&mut current_subkey, &mut subkeys);
                    current_subkey = Some(ParsedSubkey {
                        body: packet.body.to_vec(),
                        signatures: Vec::new(),
                    });
                }
                2 => {
                    let signature = packet.body.to_vec();
                    if let Some(subkey) = &mut current_subkey {
                        subkey.signatures.push(signature);
                    } else if let Some(user) = &mut current_user {
                        user.signatures.push(signature);
                    } else {
                        direct_signatures.push(signature);
                    }
                }
                12 => {}
                other => {
                    return Err(format!("Неподдерживаемый пакет GPG-ключа (тег {other})"));
                }
            }
        }
        flush_current(&mut current_user, &mut users);
        flush_current(&mut current_subkey, &mut subkeys);

        if users.is_empty() {
            return Err("В GPG-ключе нет User ID".to_string());
        }

        let mut expiration = validate_direct_signatures(&primary, &direct_signatures)?;
        let user_ids = validate_users(&primary, &users, &mut expiration)?;
        let parsed_subkeys = validate_subkeys(&primary, &subkeys)?;

        Ok(Self {
            primary,
            user_ids,
            subkeys: parsed_subkeys,
            expires: expiration.map(|(_, expires_at)| expires_at),
        })
    }

    pub(super) fn fingerprint_hex(&self) -> String {
        hex_lower(&self.primary.fingerprint)
    }

    pub(super) fn user_ids(&self) -> &[String] {
        &self.user_ids
    }

    pub(super) const fn created(&self) -> u32 {
        self.primary.created
    }

    pub(super) const fn expires(&self) -> Option<u64> {
        self.expires
    }

    /// Проверяет detached-подпись этим ключом (основным или signing-подключом).
    pub(super) fn verify_detached(&self, signature: &V5Signature, data: &[u8]) -> bool {
        if signature.sig_type != 0x00 {
            return false;
        }
        if verify_with_key(signature, &self.primary, &[data]).is_ok() {
            return true;
        }
        self.subkeys
            .iter()
            .filter(|subkey| subkey.can_sign)
            .any(|subkey| verify_with_key(signature, &subkey.key, &[data]).is_ok())
    }

    /// Есть ли в подписи идентификатор этого ключа или одного из подключей.
    pub(super) fn matches_issuer(&self, signature: &V5Signature) -> bool {
        signature_matches_key_packet(signature, &self.primary)
            || self
                .subkeys
                .iter()
                .any(|subkey| signature_matches_key_packet(signature, &subkey.key))
    }

    /// Относится ли ключ (или его подключ) к fingerprint/key id из подписи.
    pub(super) fn matches_signer(&self, fingerprint: Option<&str>, key_id: Option<&str>) -> bool {
        key_packet_matches_signer(&self.primary, fingerprint, key_id)
            || self
                .subkeys
                .iter()
                .any(|subkey| key_packet_matches_signer(&subkey.key, fingerprint, key_id))
    }

    /// Fingerprint и key id основного ключа и подключей в нижнем регистре.
    pub(super) fn lookup_terms(&self) -> Vec<String> {
        let mut terms = Vec::new();
        let mut push = |key: &V5KeyPacket| {
            terms.push(hex_lower(&key.fingerprint));
            terms.push(hex_lower(&key.key_id));
        };
        push(&self.primary);
        for subkey in &self.subkeys {
            push(&subkey.key);
        }
        terms
    }
}

fn key_packet_matches_signer(
    key: &V5KeyPacket,
    fingerprint: Option<&str>,
    key_id: Option<&str>,
) -> bool {
    let key_fp = hex_lower(&key.fingerprint);
    let key_id_hex = hex_upper(key.key_id.as_slice());
    fingerprint.is_some_and(|value| value.eq_ignore_ascii_case(&key_fp))
        || key_id.is_some_and(|value| value.eq_ignore_ascii_case(&key_id_hex))
}

impl V5Signature {
    pub(super) fn issuer_fingerprint_hex(&self) -> Option<String> {
        self.issuer_fingerprints.first().map(|fp| hex_lower(fp))
    }

    pub(super) fn issuer_key_id_hex(&self) -> Option<String> {
        self.issuer_key_ids
            .first()
            .map(|id| hex_upper(id.as_slice()))
    }
}

fn flush_current<T>(current: &mut Option<T>, out: &mut Vec<T>) {
    if let Some(value) = current.take() {
        out.push(value);
    }
}

fn parse_packets(raw: &[u8]) -> Result<Vec<Packet<'_>>, String> {
    let mut packets = Vec::new();
    let mut pos = 0_usize;
    while pos < raw.len() {
        let ctb = raw[pos];
        pos += 1;
        if ctb & 0x80 == 0 {
            return Err("Некорректный заголовок пакета GPG".to_string());
        }
        let (tag, len) = if ctb & 0x40 != 0 {
            parse_new_packet_header(ctb, raw, &mut pos)?
        } else {
            parse_old_packet_header(ctb, raw, &mut pos)?
        };
        let end = pos
            .checked_add(len)
            .filter(|&end| end <= raw.len())
            .ok_or_else(|| "Усечённый пакет GPG".to_string())?;
        packets.push(Packet {
            tag,
            body: &raw[pos..end],
        });
        pos = end;
    }
    Ok(packets)
}

fn parse_new_packet_header(ctb: u8, raw: &[u8], pos: &mut usize) -> Result<(u8, usize), String> {
    let tag = ctb & 0x3f;
    let first = *raw
        .get(*pos)
        .ok_or_else(|| "Усечённый заголовок пакета GPG".to_string())?;
    *pos += 1;
    let len = if first < 192 {
        usize::from(first)
    } else if first < 224 {
        let second = *raw
            .get(*pos)
            .ok_or_else(|| "Усечённая длина пакета GPG".to_string())?;
        *pos += 1;
        ((usize::from(first) - 192) << 8) + usize::from(second) + 192
    } else if first == 255 {
        let end = pos
            .checked_add(4)
            .filter(|&end| end <= raw.len())
            .ok_or_else(|| "Усечённая длина пакета GPG".to_string())?;
        let bytes: [u8; 4] = raw[*pos..end]
            .try_into()
            .map_err(|_| "Усечённая длина пакета GPG".to_string())?;
        *pos = end;
        usize::try_from(u32::from_be_bytes(bytes))
            .map_err(|_| "Слишком большая длина пакета GPG".to_string())?
    } else {
        return Err("Частичные длины пакетов GPG не поддерживаются".to_string());
    };
    Ok((tag, len))
}

fn parse_old_packet_header(ctb: u8, raw: &[u8], pos: &mut usize) -> Result<(u8, usize), String> {
    let tag = (ctb >> 2) & 0x0f;
    let len_type = ctb & 0x03;
    let len = match len_type {
        0 => {
            let byte = *raw
                .get(*pos)
                .ok_or_else(|| "Усечённая длина пакета GPG".to_string())?;
            *pos += 1;
            usize::from(byte)
        }
        1 => {
            let end = pos
                .checked_add(2)
                .filter(|&end| end <= raw.len())
                .ok_or_else(|| "Усечённая длина пакета GPG".to_string())?;
            let bytes: [u8; 2] = raw[*pos..end]
                .try_into()
                .map_err(|_| "Усечённая длина пакета GPG".to_string())?;
            *pos = end;
            usize::from(u16::from_be_bytes(bytes))
        }
        2 => {
            let end = pos
                .checked_add(4)
                .filter(|&end| end <= raw.len())
                .ok_or_else(|| "Усечённая длина пакета GPG".to_string())?;
            let bytes: [u8; 4] = raw[*pos..end]
                .try_into()
                .map_err(|_| "Усечённая длина пакета GPG".to_string())?;
            *pos = end;
            usize::try_from(u32::from_be_bytes(bytes))
                .map_err(|_| "Слишком большая длина пакета GPG".to_string())?
        }
        _ => raw.len().saturating_sub(*pos),
    };
    Ok((tag, len))
}

fn parse_key_packet(body: &[u8]) -> Result<V5KeyPacket, String> {
    if body.len() < 10 {
        return Err("Слишком короткий пакет ключа GPG".to_string());
    }
    if body[0] != 5 {
        return Err(format!(
            "Поддерживаются только v5-ключи GPG (найдена версия {})",
            body[0]
        ));
    }
    let created = u32::from_be_bytes(
        body[1..5]
            .try_into()
            .map_err(|_| "Некорректная дата создания ключа GPG".to_string())?,
    );
    let algorithm = body[5];
    let material_len = usize::try_from(u32::from_be_bytes(
        body[6..10]
            .try_into()
            .map_err(|_| "Некорректная длина материала ключа GPG".to_string())?,
    ))
    .map_err(|_| "Слишком большая длина материала ключа GPG".to_string())?;
    let material = body
        .get(10..)
        .filter(|material| material.len() == material_len)
        .ok_or_else(|| "Длина материала ключа GPG не совпадает с пакетом".to_string())?;
    let fingerprint = compute_fingerprint(body)?;
    let key_id: [u8; 8] = fingerprint[..8]
        .try_into()
        .map_err(|_| "Некорректный fingerprint ключа GPG".to_string())?;
    let ed448 = if algorithm == ED448_ALGORITHM {
        Some(parse_ed448_params(material)?)
    } else {
        None
    };
    Ok(V5KeyPacket {
        body: body.to_vec(),
        fingerprint,
        key_id,
        algorithm,
        created,
        ed448,
    })
}

fn compute_fingerprint(body: &[u8]) -> Result<[u8; 32], String> {
    let len =
        u32::try_from(body.len()).map_err(|_| "Слишком длинный пакет ключа GPG".to_string())?;
    let mut hasher = HashAlgorithm::Sha256
        .new_hasher()
        .map_err(|e| format!("Не удалось вычислить fingerprint GPG-ключа: {e}"))?;
    hasher.update(&[0x9a]);
    hasher.update(&len.to_be_bytes());
    hasher.update(body);
    let digest = hasher.finalize();
    digest
        .as_ref()
        .try_into()
        .map_err(|_| "Не удалось вычислить fingerprint GPG-ключа".to_string())
}

fn parse_ed448_params(material: &[u8]) -> Result<Ed448PublicParams, String> {
    let oid_len = usize::from(
        *material
            .first()
            .ok_or_else(|| "Пустой материал ключа Ed448".to_string())?,
    );
    let oid_end = 1_usize
        .checked_add(oid_len)
        .filter(|&end| end <= material.len())
        .ok_or_else(|| "Некорректный OID ключа Ed448".to_string())?;
    if oid_len != ED448_OID.len() || material[1..oid_end] != ED448_OID {
        return Err("Неподдерживаемый OID ключа Ed448".to_string());
    }
    let mut pos = oid_end;
    let point = read_mpi(material, &mut pos)?;
    if pos != material.len() {
        return Err("Лишние данные в ключе Ed448".to_string());
    }
    let point = left_pad(&point, 57)?;
    Ed448PublicParams::try_from_reader(&point[..])
        .map_err(|e| format!("Некорректный публичный ключ Ed448: {e}"))
}

fn validate_direct_signatures(
    primary: &V5KeyPacket,
    signatures: &[Vec<u8>],
) -> Result<Option<(u32, u64)>, String> {
    let mut expiration = None;
    for raw in signatures {
        let signature = parse_v5_signature(raw)?;
        if signature.sig_type != 0x1f {
            continue;
        }
        if !signature.issuers_empty() && !signature_matches_key_packet(&signature, primary) {
            continue;
        }
        let key_hash = key_hash_chunks(primary)?;
        verify_with_key(&signature, primary, &[&key_hash])
            .map_err(|e| format!("Некорректная самоподпись ключа: {e}"))?;
        update_expiration(primary, &signature, &mut expiration);
    }
    Ok(expiration)
}

fn validate_users(
    primary: &V5KeyPacket,
    users: &[ParsedUser],
    expiration: &mut Option<(u32, u64)>,
) -> Result<Vec<String>, String> {
    let mut validated = Vec::with_capacity(users.len());
    for user in users {
        if user.signatures.is_empty() {
            return Err(format!("У User ID '{}' нет самоподписи GPG", user.id));
        }
        let mut valid = 0_usize;
        let mut primary_uid = false;
        for raw in &user.signatures {
            let signature = parse_v5_signature(raw)?;
            if !(0x10..=0x13).contains(&signature.sig_type) {
                return Err("Неожиданный тип подписи User ID в GPG-ключе".to_string());
            }
            if !signature.issuers_empty() && !signature_matches_key_packet(&signature, primary) {
                continue;
            }
            let key_hash = key_hash_chunks(primary)?;
            let uid_hash = uid_hash_chunks(user.id.as_bytes())?;
            verify_with_key(&signature, primary, &[&key_hash, &uid_hash])
                .map_err(|e| format!("Некорректная самоподпись User ID: {e}"))?;
            valid += 1;
            if signature.primary_user {
                primary_uid = true;
            }
            update_expiration(primary, &signature, expiration);
        }
        if valid == 0 {
            return Err(format!(
                "У User ID '{}' нет корректной самоподписи GPG",
                user.id
            ));
        }
        validated.push((user.id.clone(), primary_uid));
    }

    // Primary UID помечаем вперёд; если ни один не помечен — сохраняем порядок.
    let mut primary_ids: Vec<String> = validated
        .iter()
        .filter(|(_, is_primary)| *is_primary)
        .map(|(id, _)| id.clone())
        .collect();
    let mut other_ids: Vec<String> = validated
        .into_iter()
        .filter(|(_, is_primary)| !*is_primary)
        .map(|(id, _)| id)
        .collect();
    primary_ids.append(&mut other_ids);
    Ok(primary_ids)
}

fn validate_subkeys(
    primary: &V5KeyPacket,
    subkeys: &[ParsedSubkey],
) -> Result<Vec<V5Subkey>, String> {
    let mut validated = Vec::with_capacity(subkeys.len());
    let primary_hash = key_hash_chunks(primary)?;
    for subkey in subkeys {
        if subkey.signatures.is_empty() {
            return Err("У подключa GPG нет самоподписи".to_string());
        }
        let key = parse_key_packet(&subkey.body)?;
        let key_hash = key_hash_chunks(&key)?;
        let mut valid = 0_usize;
        let mut can_sign = false;
        for raw in &subkey.signatures {
            let signature = parse_v5_signature(raw)?;
            if signature.sig_type != 0x18 {
                continue;
            }
            if !signature.issuers_empty() && !signature_matches_key_packet(&signature, primary) {
                continue;
            }
            verify_with_key(&signature, primary, &[&primary_hash, &key_hash])
                .map_err(|e| format!("Некорректная самоподпись подключa: {e}"))?;
            valid += 1;
            let sign_flag = signature
                .key_flags
                .is_some_and(|flags| flags & KEY_FLAG_SIGN != 0);
            let back_signature =
                verify_back_signature(&signature, &key, &[&primary_hash, &key_hash], sign_flag)?;
            if sign_flag {
                if !back_signature {
                    return Err(
                        "У signing-подключa GPG нет корректной обратной подписи".to_string()
                    );
                }
                can_sign = true;
            }
        }
        if valid == 0 {
            return Err("У подключa GPG нет корректной самоподписи".to_string());
        }
        validated.push(V5Subkey { key, can_sign });
    }
    Ok(validated)
}

fn verify_back_signature(
    binding: &V5Signature,
    subkey: &V5KeyPacket,
    chunks: &[&[u8]],
    required: bool,
) -> Result<bool, String> {
    let mut found = false;
    for raw in &binding.embedded_signatures {
        let embedded = parse_v5_signature(raw)?;
        if embedded.sig_type != 0x19 {
            continue;
        }
        verify_with_key(&embedded, subkey, chunks)
            .map_err(|e| format!("Некорректная обратная подпись подключa: {e}"))?;
        found = true;
    }
    if required && !found {
        return Ok(false);
    }
    Ok(found)
}

fn update_expiration(
    primary: &V5KeyPacket,
    signature: &V5Signature,
    expiration: &mut Option<(u32, u64)>,
) {
    let Some(duration) = signature.key_expiration else {
        return;
    };
    let created = signature.created.unwrap_or(primary.created);
    if expiration.is_none_or(|(previous, _)| created >= previous) {
        *expiration = Some((created, u64::from(primary.created) + u64::from(duration)));
    }
}

fn parse_v5_signature(body: &[u8]) -> Result<V5Signature, String> {
    if body.len() < 8 {
        return Err("Слишком короткий пакет подписи GPG".to_string());
    }
    if body[0] != 5 {
        return Err(format!(
            "Поддерживаются только v5-подписи GPG (найдена версия {})",
            body[0]
        ));
    }
    let sig_type = body[1];
    let pk_algo = body[2];
    let hash_algo = body[3];
    let hashed_len =
        usize::from(u16::from_be_bytes(body[4..6].try_into().map_err(|_| {
            "Некорректная длина hashed-области подписи".to_string()
        })?));
    let hashed_end = 6_usize
        .checked_add(hashed_len)
        .filter(|&end| end <= body.len())
        .ok_or_else(|| "Усечённая hashed-область подписи GPG".to_string())?;
    let unhashed_len_end = hashed_end
        .checked_add(2)
        .filter(|&end| end <= body.len())
        .ok_or_else(|| "Усечённая подпись GPG".to_string())?;
    let unhashed_len = usize::from(u16::from_be_bytes(
        body[hashed_end..unhashed_len_end]
            .try_into()
            .map_err(|_| "Некорректная длина unhashed-области подписи".to_string())?,
    ));
    let unhashed_end = unhashed_len_end
        .checked_add(unhashed_len)
        .filter(|&end| end <= body.len())
        .ok_or_else(|| "Усечённая unhashed-область подписи GPG".to_string())?;
    let prefix_end = unhashed_end
        .checked_add(2)
        .filter(|&end| end <= body.len())
        .ok_or_else(|| "Усечённая подпись GPG".to_string())?;
    let hash_prefix = [body[unhashed_end], body[unhashed_end + 1]];

    let mut signature = V5Signature {
        sig_type,
        pk_algo,
        hash_algo,
        header: body[..hashed_end].to_vec(),
        hash_prefix,
        mpi_data: body[prefix_end..].to_vec(),
        issuer_fingerprints: Vec::new(),
        issuer_key_ids: Vec::new(),
        created: None,
        key_expiration: None,
        key_flags: None,
        primary_user: false,
        embedded_signatures: Vec::new(),
    };
    for (subpacket_type, subpacket) in parse_subpackets(&body[6..hashed_end])? {
        signature.apply_hashed_subpacket(subpacket_type, subpacket);
    }
    for (subpacket_type, subpacket) in parse_subpackets(&body[unhashed_len_end..unhashed_end])? {
        signature.apply_unhashed_subpacket(subpacket_type, subpacket);
    }
    Ok(signature)
}

impl V5Signature {
    const fn issuers_empty(&self) -> bool {
        self.issuer_fingerprints.is_empty() && self.issuer_key_ids.is_empty()
    }

    fn apply_hashed_subpacket(&mut self, subpacket_type: u8, body: &[u8]) {
        match subpacket_type {
            SUBPACKET_SIGNATURE_CREATION_TIME if body.len() == 4 => {
                self.created = Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]));
            }
            SUBPACKET_KEY_EXPIRATION_TIME if body.len() == 4 => {
                let seconds = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                if seconds != 0 {
                    self.key_expiration = Some(seconds);
                }
            }
            SUBPACKET_KEY_FLAGS => {
                if let Some(&flags) = body.first() {
                    self.key_flags = Some(flags);
                }
            }
            SUBPACKET_PRIMARY_USER_ID => {
                if body.first().is_some_and(|&byte| byte != 0) {
                    self.primary_user = true;
                }
            }
            SUBPACKET_ISSUER_KEY_ID => self.add_issuer_key_id(body),
            SUBPACKET_ISSUER_FINGERPRINT => self.add_issuer_fingerprint(body),
            _ => {}
        }
    }

    fn apply_unhashed_subpacket(&mut self, subpacket_type: u8, body: &[u8]) {
        match subpacket_type {
            SUBPACKET_ISSUER_KEY_ID => self.add_issuer_key_id(body),
            SUBPACKET_ISSUER_FINGERPRINT => self.add_issuer_fingerprint(body),
            SUBPACKET_EMBEDDED_SIGNATURE => self.embedded_signatures.push(body.to_vec()),
            _ => {}
        }
    }

    fn add_issuer_key_id(&mut self, body: &[u8]) {
        if let Ok(id) = <[u8; 8]>::try_from(body) {
            self.issuer_key_ids.push(id);
        }
    }

    fn add_issuer_fingerprint(&mut self, body: &[u8]) {
        if body.len() == 33
            && body[0] == 5
            && let Ok(fp) = <[u8; 32]>::try_from(&body[1..])
        {
            self.issuer_fingerprints.push(fp);
        }
    }
}

fn parse_subpackets(data: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos < data.len() {
        let first = data[pos];
        pos += 1;
        let len = if first < 192 {
            usize::from(first)
        } else if first < 255 {
            let second = *data
                .get(pos)
                .ok_or_else(|| "Усечённая длина подпакета подписи GPG".to_string())?;
            pos += 1;
            ((usize::from(first) - 192) << 8) + usize::from(second) + 192
        } else {
            let end = pos
                .checked_add(4)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| "Усечённая длина подпакета подписи GPG".to_string())?;
            let bytes: [u8; 4] = data[pos..end]
                .try_into()
                .map_err(|_| "Усечённая длина подпакета подписи GPG".to_string())?;
            pos = end;
            usize::try_from(u32::from_be_bytes(bytes))
                .map_err(|_| "Слишком большая длина подпакета подписи GPG".to_string())?
        };
        let end = pos
            .checked_add(len)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "Усечённый подпакет подписи GPG".to_string())?;
        let packet = &data[pos..end];
        let (&type_byte, body) = packet
            .split_first()
            .ok_or_else(|| "Пустой подпакет подписи GPG".to_string())?;
        out.push((type_byte & 0x7f, body));
        pos = end;
    }
    Ok(out)
}

fn signature_matches_key_packet(signature: &V5Signature, key: &V5KeyPacket) -> bool {
    signature.issuer_fingerprints.contains(&key.fingerprint)
        || signature.issuer_key_ids.contains(&key.key_id)
}

fn key_hash_chunks(key: &V5KeyPacket) -> Result<Vec<u8>, String> {
    v5_prefix_hash(0x9a, &key.body)
}

fn uid_hash_chunks(uid: &[u8]) -> Result<Vec<u8>, String> {
    v5_prefix_hash(0xb4, uid)
}

fn v5_prefix_hash(tag: u8, data: &[u8]) -> Result<Vec<u8>, String> {
    let len = u32::try_from(data.len())
        .map_err(|_| "Слишком длинные данные для хеширования GPG".to_string())?;
    let mut out = Vec::with_capacity(5 + data.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

fn verify_with_key(
    signature: &V5Signature,
    key: &V5KeyPacket,
    chunks: &[&[u8]],
) -> Result<(), String> {
    if signature.pk_algo != ED448_ALGORITHM {
        return Err(format!(
            "Неподдерживаемый алгоритм подписи GPG {}",
            signature.pk_algo
        ));
    }
    let params = key
        .ed448
        .as_ref()
        .ok_or_else(|| "Ключ не содержит Ed448-материала".to_string())?;
    let hash_algorithm = HashAlgorithm::from(signature.hash_algo);
    let header_len = u32::try_from(signature.header.len())
        .map_err(|_| "Слишком большой заголовок подписи GPG".to_string())?;
    let mut hasher = hash_algorithm
        .new_hasher()
        .map_err(|e| format!("Неподдерживаемый алгоритм хеширования подписи GPG: {e}"))?;
    for chunk in chunks {
        hasher.update(chunk);
    }
    hasher.update(&signature.header);
    if matches!(signature.sig_type, 0x00 | 0x01) {
        // Для v5 detached-подписей GnuPG хеширует пустой literal-заголовок:
        // формат данных 0, пустое имя, нулевой timestamp.
        hasher.update(&[0_u8; 6]);
    }
    hasher.update(&V5_SIGNATURE_TRAILER);
    hasher.update(&header_len.to_be_bytes());
    let digest = hasher.finalize();
    if digest.len() < 2
        || digest[0] != signature.hash_prefix[0]
        || digest[1] != signature.hash_prefix[1]
    {
        return Err("Хеш-префикс подписи GPG не совпадает".to_string());
    }
    let sig_bytes = ed448_signature_bytes(&signature.mpi_data)?;
    ed448::verify(&params.key, hash_algorithm, &digest, &sig_bytes)
        .map_err(|e| format!("Проверка подписи Ed448 не прошла: {e}"))
}

fn ed448_signature_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0_usize;
    let r = read_mpi(data, &mut pos)?;
    let s = read_mpi(data, &mut pos)?;
    if pos != data.len() {
        return Err("Лишние данные после подписи Ed448".to_string());
    }
    let mut out = Vec::with_capacity(114);
    out.extend_from_slice(&left_pad(&r, 57)?);
    out.extend_from_slice(&left_pad(&s, 57)?);
    Ok(out)
}

fn read_mpi(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    let len_end = pos
        .checked_add(2)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| "Усечённый MPI в пакете GPG".to_string())?;
    let bits = usize::from(u16::from_be_bytes(
        data[*pos..len_end]
            .try_into()
            .map_err(|_| "Усечённый MPI в пакете GPG".to_string())?,
    ));
    *pos = len_end;
    let len = bits.div_ceil(8);
    let end = pos
        .checked_add(len)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| "Усечённый MPI в пакете GPG".to_string())?;
    let value = data[*pos..end].to_vec();
    *pos = end;
    Ok(value)
}

fn left_pad(value: &[u8], len: usize) -> Result<Vec<u8>, String> {
    if value.len() > len {
        return Err("MPI GPG длиннее ожидаемого".to_string());
    }
    let mut out = vec![0_u8; len];
    out[len - value.len()..].copy_from_slice(value);
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out
}
