//! Нативный `git-upload-pack` (clone/fetch) на `gix` — без запуска системного `git`.
//!
//! Реализуется только протокол v0 (его и объявляет `handshake`). Сервер не хранит
//! состояние между POST-запросами stateless RPC, поэтому каждый запрос либо
//! завершает раунд переговоров (`ACK ... common`/`NAK`), либо сразу отдаёт пак:
//! по `done`, либо по `no-done` после `ACK ... ready`. Клиентские `have` не
//! сокращают пак — он всегда содержит все объекты, достижимые из `want`.

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use gix::{
    ObjectId,
    objs::{Exists, Kind, tree::EntryKind},
    odb::pack::data::{
        Version,
        output::{
            bytes::FromEntriesIter,
            count::{
                self,
                objects::{ObjectExpansion, Options as CountOptions},
            },
            entry::{
                self,
                iter_from_counts::{Mode as PackMode, Options as EntryOptions},
            },
        },
    },
};
use std::{collections::HashSet, path::Path, sync::atomic::AtomicBool};
use tracing::{debug, warn};

/// Максимальный размер данных в pkt-line с `side-band-64k`.
const SIDEBAND_64K_PAYLOAD: usize = 65_515;
/// Максимальный размер данных в pkt-line устаревшего `side-band`.
const SIDEBAND_CLASSIC_PAYLOAD: usize = 995;
/// Максимальный размер полезной нагрузки обычного pkt-line.
const PKT_MAX_PAYLOAD: usize = 65_516;

/// Разобранный запрос `git-upload-pack` (протокол v0).
#[derive(Debug, Default)]
struct Request {
    wants: Vec<ObjectId>,
    haves: Vec<ObjectId>,
    done: bool,
    ack_mode: AckMode,
    no_done: bool,
    sideband_payload: Option<usize>,
    ofs_delta: bool,
}

/// Запрошенный клиентом режим подтверждений (`multi_ack`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum AckMode {
    /// Обычный протокол v0 без `multi_ack`.
    #[default]
    None,
    /// `multi_ack`: `ACK <oid> continue`.
    Basic,
    /// `multi_ack_detailed`: `ACK <oid> common` / `ACK <oid> ready`.
    Detailed,
}

/// Один pkt-line из запроса.
enum Pkt<'a> {
    Data(&'a [u8]),
    Flush,
}

/// Обработать запрос `git-upload-pack` и вернуть тело ответа.
///
/// # Errors
///
/// Возвращает текст ошибки, если запрос не разбирается, репозиторий не открывается
/// или пак не удаётся собрать. Текст показывается клиенту как `ERR`-строка.
pub fn handle(repo_path: &Path, body: &[u8]) -> Result<Vec<u8>, String> {
    let request = parse_request(body)?;
    let repo = gix::open(repo_path).map_err(|err| format!("cannot open repository: {err}"))?;

    if request.wants.is_empty() {
        // Stateless RPC: «у меня всё есть» — клиент присылает пустой запрос.
        debug!("upload-pack request without wants: client is up to date");
        return Ok(Vec::new());
    }

    let known = known_haves(&repo, &request.haves);
    let common = known.last().copied();

    if request.done {
        let mut response = final_ack_prefix(&request, common);
        let pack = generate_pack(repo, &request.wants)?;
        debug!(
            pack_bytes = pack.len(),
            sideband = request.sideband_payload.is_some(),
            "native upload-pack built a pack"
        );
        append_pack(&mut response, &pack, &request);
        return Ok(response);
    }

    let mut response = round_ack_prefix(&request, &known);
    if request.no_done
        && let Some(common) = common
    {
        // `no-done` (только stateless RPC): сообщаем `ready` и сразу отдаём пак.
        write_pkt(&mut response, format!("ACK {common} ready\n").as_bytes());
        write_pkt(&mut response, format!("ACK {common}\n").as_bytes());
        let pack = generate_pack(repo, &request.wants)?;
        debug!(
            pack_bytes = pack.len(),
            sideband = request.sideband_payload.is_some(),
            "native upload-pack built a pack after ready"
        );
        append_pack(&mut response, &pack, &request);
        return Ok(response);
    }
    if common.is_none() || uses_multi_ack(&request) {
        write_pkt(&mut response, b"NAK\n");
    }
    Ok(response)
}

/// Преобразовать результат фоновой задачи в HTTP-ответ.
#[must_use]
pub fn into_response(result: Result<Result<Vec<u8>, String>, tokio::task::JoinError>) -> Response {
    match result {
        Ok(Ok(body)) => upload_pack_result(body),
        Ok(Err(message)) => {
            warn!(error = %message, "native upload-pack failed");
            let mut body = Vec::new();
            let message = message.replace('\n', " ");
            let message: String = message.chars().take(1000).collect();
            write_pkt(&mut body, format!("ERR {message}\n").as_bytes());
            body.extend_from_slice(b"0000");
            upload_pack_result(body)
        }
        Err(err) => {
            warn!(error = %err, "native upload-pack task failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
        }
    }
}

fn upload_pack_result(body: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-git-upload-pack-result"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

// -------------------- Разбор запроса --------------------

fn parse_request(body: &[u8]) -> Result<Request, String> {
    let mut request = Request::default();
    let mut capabilities_parsed = false;
    let mut input = body;

    while let Some((pkt, rest)) = next_pkt(input)? {
        input = rest;
        let Pkt::Data(payload) = pkt else {
            continue;
        };
        let line = std::str::from_utf8(payload)
            .map_err(|_| "request contains a non-UTF-8 pkt-line".to_string())?;
        let line = line.trim_end_matches('\n');

        if let Some(rest) = line.strip_prefix("want ") {
            let (id, capabilities) = split_first_token(rest);
            request.wants.push(parse_object_id(id)?);
            if !capabilities_parsed {
                capabilities_parsed = true;
                parse_capabilities(capabilities, &mut request)?;
            }
        } else if let Some(rest) = line.strip_prefix("have ") {
            request.haves.push(parse_object_id(rest.trim())?);
        } else if line == "done" {
            request.done = true;
        } else if line.starts_with("shallow ")
            || line.starts_with("deepen")
            || line.starts_with("filter ")
        {
            return Err("shallow and filtered fetches are not supported".to_string());
        }
    }

    if !request.wants.is_empty() && !request.ofs_delta {
        // Пак строится из готовых объектов в паках, поэтому может содержать OFS_DELTA.
        return Err("client did not request ofs-delta, which this server requires".to_string());
    }

    Ok(request)
}

fn next_pkt(input: &[u8]) -> Result<Option<(Pkt<'_>, &[u8])>, String> {
    if input.is_empty() {
        return Ok(None);
    }
    if input.len() < 4 {
        return Err("truncated pkt-line length".to_string());
    }
    let length = decode_length(&input[..4])?;
    let rest = &input[4..];
    if length == 0 {
        return Ok(Some((Pkt::Flush, rest)));
    }
    if length < 4 {
        return Err(format!("invalid pkt-line length {length}"));
    }
    let payload_len = length - 4;
    if rest.len() < payload_len {
        return Err("truncated pkt-line".to_string());
    }
    let (payload, tail) = rest.split_at(payload_len);
    Ok(Some((Pkt::Data(payload), tail)))
}

fn decode_length(bytes: &[u8]) -> Result<usize, String> {
    let mut value = 0_usize;
    for &byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return Err("invalid pkt-line length".to_string()),
        };
        value = value * 16 + usize::from(digit);
    }
    Ok(value)
}

fn split_first_token(text: &str) -> (&str, &str) {
    // В запросе возможности отделяются пробелом; NUL встречается у отдельных клиентов.
    text.find([' ', '\0'])
        .map_or((text, ""), |index| (&text[..index], &text[index + 1..]))
}

fn parse_object_id(text: &str) -> Result<ObjectId, String> {
    ObjectId::from_hex(text.trim().as_bytes()).map_err(|_| format!("invalid object id: {text}"))
}

fn parse_capabilities(capabilities: &str, request: &mut Request) -> Result<(), String> {
    for capability in capabilities.split_whitespace() {
        match capability {
            "side-band-64k" => request.sideband_payload = Some(SIDEBAND_64K_PAYLOAD),
            "side-band" => {
                request
                    .sideband_payload
                    .get_or_insert(SIDEBAND_CLASSIC_PAYLOAD);
            }
            "ofs-delta" => request.ofs_delta = true,
            "multi_ack_detailed" => request.ack_mode = AckMode::Detailed,
            "multi_ack" => {
                if request.ack_mode == AckMode::None {
                    request.ack_mode = AckMode::Basic;
                }
            }
            "no-done" => request.no_done = true,
            "deepen-since" | "deepen-not" | "deepen-relative" => {
                return Err("shallow fetches are not supported".to_string());
            }
            "thin-pack" | "include-tag" | "no-progress" | "shallow" | "object-format=sha1" => {}
            other if other.starts_with("agent=") => {}
            other => debug!(capability = %other, "ignoring unknown upload-pack capability"),
        }
    }
    Ok(())
}

/// `multi_ack_detailed` включает и обычный `multi_ack`: клиент понимает `ACK ... common`.
const fn uses_multi_ack(request: &Request) -> bool {
    !matches!(request.ack_mode, AckMode::None)
}

// -------------------- Сборка пака --------------------

/// Все известные серверу объекты из списка `have` (в порядке запроса).
fn known_haves(repo: &gix::Repository, haves: &[ObjectId]) -> Vec<ObjectId> {
    haves
        .iter()
        .copied()
        .filter(|id| repo.objects.exists(id.as_ref()))
        .collect()
}

/// Ответ на раунд переговоров: подтверждения для известных `have`.
fn round_ack_prefix(request: &Request, known: &[ObjectId]) -> Vec<u8> {
    let mut out = Vec::new();
    match request.ack_mode {
        AckMode::Detailed => {
            for id in known {
                write_pkt(&mut out, format!("ACK {id} common\n").as_bytes());
            }
        }
        AckMode::Basic => {
            for id in known {
                write_pkt(&mut out, format!("ACK {id} continue\n").as_bytes());
            }
        }
        AckMode::None => {}
    }
    if request.ack_mode == AckMode::None
        && let Some(id) = known.first()
    {
        // Без `multi_ack` сервер подтверждает только первый общий объект.
        write_pkt(&mut out, format!("ACK {id}\n").as_bytes());
    }
    out
}

/// Ответ на финальный раунд: с `multi_ack` подтверждаем общий объект, иначе `NAK`.
fn final_ack_prefix(request: &Request, common: Option<ObjectId>) -> Vec<u8> {
    let mut out = Vec::new();
    match common {
        Some(id) if uses_multi_ack(request) => {
            write_pkt(&mut out, format!("ACK {id}\n").as_bytes());
        }
        Some(_) => {}
        None => write_pkt(&mut out, b"NAK\n"),
    }
    out
}

fn generate_pack(repo: gix::Repository, wants: &[ObjectId]) -> Result<Vec<u8>, String> {
    let roots = collect_roots(&repo, wants)?;
    if roots.is_empty() {
        return Err("nothing to send: requested objects are unreachable".to_string());
    }
    let hash_kind = repo.object_hash();
    // Пак собирается по позициям в уже существующих паках: выгружать их нельзя.
    let mut store = repo.objects.into_inner().into_inner();
    store.prevent_pack_unload();
    let odb = gix::odb::Cache::from(store);

    let (counts, _outcome) = count::objects(
        odb.clone(),
        Box::new(roots.into_iter().map(Ok)),
        &gix::progress::Discard,
        &AtomicBool::new(false),
        CountOptions {
            input_object_expansion: ObjectExpansion::TreeContents,
            ..Default::default()
        },
    )
    .map_err(|err| format!("cannot count objects: {err}"))?;

    let entries = entry::iter_from_counts(
        counts,
        odb,
        Box::new(gix::progress::Discard),
        EntryOptions {
            mode: PackMode::PackCopyAndBaseObjects,
            allow_thin_pack: false,
            ..Default::default()
        },
    )
    .map_err(|err| format!("cannot prepare pack entries: {err}"))?;

    let mut objects = Vec::new();
    for chunk in gix::parallel::InOrderIter::from(entries) {
        let chunk = chunk.map_err(|err| format!("cannot build pack entry: {err}"))?;
        objects.extend(chunk);
    }

    let total = objects.len();
    objects.retain(|entry| !entry.is_invalid());
    if objects.len() != total {
        warn!(
            missing = total - objects.len(),
            "pack omits objects that are not stored locally (submodule links)"
        );
    }
    let object_count =
        u32::try_from(objects.len()).map_err(|_| "too many objects for one pack".to_string())?;

    let mut writer = FromEntriesIter::new(
        std::iter::once(Ok(objects)),
        Vec::new(),
        object_count,
        Version::V2,
        hash_kind,
    );
    for written in &mut writer {
        written.map_err(|err| format!("cannot write pack: {err}"))?;
    }
    Ok(writer.into_write())
}

/// Собрать корневые объекты для пака: коммиты (с предками), теги, деревья и блобы.
fn collect_roots(repo: &gix::Repository, wants: &[ObjectId]) -> Result<Vec<ObjectId>, String> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let mut commits = Vec::new();
    let mut pending = Vec::new();

    for &want in wants {
        enqueue_want(
            repo,
            want,
            &mut roots,
            &mut seen,
            &mut commits,
            &mut pending,
        )?;
    }

    while let Some(id) = pending.pop() {
        let commit = repo
            .find_object(id)
            .map_err(|err| format!("cannot read commit {id}: {err}"))?
            .try_into_commit()
            .map_err(|err| format!("object {id} is not a commit: {err}"))?;
        for parent in commit.parent_ids() {
            let parent = parent.detach();
            if seen.insert(parent) {
                commits.push(parent);
                pending.push(parent);
            }
        }
    }

    roots.extend(commits);
    Ok(roots)
}

fn enqueue_want(
    repo: &gix::Repository,
    want: ObjectId,
    roots: &mut Vec<ObjectId>,
    seen: &mut HashSet<ObjectId>,
    commits: &mut Vec<ObjectId>,
    pending: &mut Vec<ObjectId>,
) -> Result<(), String> {
    let mut id = want;
    loop {
        let object = repo
            .find_object(id)
            .map_err(|err| format!("cannot read object {id}: {err}"))?;
        match object.kind {
            Kind::Tag => {
                if seen.insert(id) {
                    roots.push(id);
                }
                id = object
                    .try_into_tag()
                    .map_err(|err| format!("object {id} is not a tag: {err}"))?
                    .target_id()
                    .map_err(|err| format!("cannot resolve tag {id}: {err}"))?
                    .detach();
            }
            Kind::Commit => {
                if seen.insert(id) {
                    commits.push(id);
                    pending.push(id);
                }
                return Ok(());
            }
            Kind::Tree | Kind::Blob => {
                // `TreeContents` раскрывает только коммиты, поэтому дерево/блоб обходим сами.
                return collect_tree_objects(repo, id, roots, seen);
            }
        }
    }
}

fn collect_tree_objects(
    repo: &gix::Repository,
    root: ObjectId,
    roots: &mut Vec<ObjectId>,
    seen: &mut HashSet<ObjectId>,
) -> Result<(), String> {
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let object = repo
            .find_object(id)
            .map_err(|err| format!("cannot read object {id}: {err}"))?;
        match object.kind {
            Kind::Tree => {
                roots.push(id);
                let tree = object
                    .try_into_tree()
                    .map_err(|err| format!("object {id} is not a tree: {err}"))?;
                for entry in tree.iter() {
                    let entry = entry.map_err(|err| format!("cannot read tree {id}: {err}"))?;
                    // gitlink-и (сабмодули) локально не хранятся.
                    if entry.kind() != EntryKind::Commit {
                        stack.push(entry.object_id());
                    }
                }
            }
            Kind::Blob => roots.push(id),
            kind => {
                return Err(format!("unexpected object kind {kind} at {id}"));
            }
        }
    }
    Ok(())
}

// -------------------- Формирование ответа --------------------

/// Дописать пак к уже сформированному префиксу (`ACK`/`NAK`).
fn append_pack(response: &mut Vec<u8>, pack: &[u8], request: &Request) {
    if let Some(limit) = request.sideband_payload {
        for chunk in pack.chunks(limit) {
            write_sideband(response, 1, chunk);
        }
        response.extend_from_slice(b"0000");
    } else {
        response.extend_from_slice(pack);
    }
}

fn write_pkt(out: &mut Vec<u8>, payload: &[u8]) {
    let length = payload.len() + 4;
    debug_assert!(payload.len() <= PKT_MAX_PAYLOAD);
    out.extend_from_slice(&encode_length(length));
    out.extend_from_slice(payload);
}

fn write_sideband(out: &mut Vec<u8>, band: u8, data: &[u8]) {
    let length = data.len() + 5;
    debug_assert!(length <= 65_520);
    out.extend_from_slice(&encode_length(length));
    out.push(band);
    out.extend_from_slice(data);
}

const fn encode_length(length: usize) -> [u8; 4] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    [
        HEX[(length >> 12) & 0xF],
        HEX[(length >> 8) & 0xF],
        HEX[(length >> 4) & 0xF],
        HEX[length & 0xF],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(payload: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_pkt(&mut out, payload.as_bytes());
        out
    }

    fn sample_request(extra: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(pkt(&format!(
            "want {} side-band-64k ofs-delta agent=git/2.0\n",
            "a".repeat(40)
        )));
        body.extend(pkt("have 0000000000000000000000000000000000000000\n"));
        body.extend(pkt("done\n"));
        body.extend_from_slice(extra.as_bytes());
        body
    }

    #[test]
    fn parses_wants_haves_capabilities_and_done() {
        let body = sample_request("");
        let request = parse_request(&body).expect("request must parse");
        assert_eq!(request.wants.len(), 1);
        assert_eq!(request.wants[0].to_hex().to_string(), "a".repeat(40));
        assert_eq!(request.haves.len(), 1);
        assert!(request.done);
        assert!(request.ofs_delta);
        assert_eq!(request.sideband_payload, Some(SIDEBAND_64K_PAYLOAD));
    }

    #[test]
    fn accepts_nul_separated_capabilities() {
        let mut body = Vec::new();
        body.extend(pkt(&format!(
            "want {}\0side-band-64k ofs-delta\n",
            "c".repeat(40)
        )));
        body.extend(pkt("done\n"));
        let request = parse_request(&body).expect("NUL separator must be accepted");
        assert!(request.ofs_delta);
        assert_eq!(request.sideband_payload, Some(SIDEBAND_64K_PAYLOAD));
    }

    #[test]
    fn accepts_requests_without_wants() {
        // Stateless RPC: «у меня всё уже есть» — клиент присылает только done/flush.
        let request = parse_request(b"00000009done\n0000").expect("empty request must parse");
        assert_eq!(request.wants.len(), 0);
        assert!(request.done);
    }

    #[test]
    fn rejects_wants_without_ofs_delta() {
        let mut body = Vec::new();
        body.extend(pkt(&format!("want {}\n", "b".repeat(40))));
        body.extend(pkt("done\n"));
        assert!(parse_request(&body).is_err());
    }

    #[test]
    fn parses_multi_ack_and_no_done() {
        let mut body = Vec::new();
        body.extend(pkt(&format!(
            "want {} multi_ack_detailed no-done side-band-64k ofs-delta\n",
            "d".repeat(40)
        )));
        body.extend(pkt("done\n"));
        let request = parse_request(&body).expect("request must parse");
        assert_eq!(request.ack_mode, AckMode::Detailed);
        assert!(request.no_done);
    }

    #[test]
    fn rejects_shallow_and_filter_requests() {
        for line in [
            "shallow 1111111111111111111111111111111111111111\n",
            "deepen 1\n",
            "filter blob:none\n",
        ] {
            let body = sample_request(line);
            assert!(parse_request(&body).is_err(), "must reject {line}");
        }
    }

    #[test]
    fn rejects_malformed_pkt_lines() {
        assert!(parse_request(b"zzzz").is_err());
        assert!(parse_request(b"0009want").is_err());
        assert!(parse_request(b"001").is_err());
    }

    #[test]
    fn round_reports_common_objects_with_multi_ack() {
        let request = Request {
            ack_mode: AckMode::Detailed,
            ..Request::default()
        };
        let known = [
            ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap(),
            ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap(),
        ];
        let prefix = round_ack_prefix(&request, &known);
        let expected = [
            pkt(&format!("ACK {} common\n", known[0])),
            pkt(&format!("ACK {} common\n", known[1])),
        ]
        .concat();
        assert_eq!(prefix, expected);
    }

    #[test]
    fn plain_ack_confirms_only_the_first_common_object() {
        let known = [
            ObjectId::from_hex(b"1111111111111111111111111111111111111111").unwrap(),
            ObjectId::from_hex(b"2222222222222222222222222222222222222222").unwrap(),
        ];
        let prefix = round_ack_prefix(&Request::default(), &known);
        assert_eq!(prefix, pkt(&format!("ACK {}\n", known[0])));
        assert_eq!(round_ack_prefix(&Request::default(), &[]), Vec::<u8>::new());
    }

    #[test]
    fn final_ack_depends_on_multi_ack() {
        let id = ObjectId::from_hex(b"3333333333333333333333333333333333333333").unwrap();
        assert_eq!(final_ack_prefix(&Request::default(), None), pkt("NAK\n"));
        assert_eq!(
            final_ack_prefix(&Request::default(), Some(id)),
            Vec::<u8>::new()
        );

        let request = Request {
            ack_mode: AckMode::Detailed,
            ..Request::default()
        };
        assert_eq!(
            final_ack_prefix(&request, Some(id)),
            pkt(&format!("ACK {id}\n"))
        );
    }

    #[test]
    fn writes_sideband_pack_with_flush() {
        let pack = vec![7_u8; SIDEBAND_CLASSIC_PAYLOAD + 1];
        let request = Request {
            sideband_payload: Some(SIDEBAND_CLASSIC_PAYLOAD),
            ..Request::default()
        };
        let mut response = final_ack_prefix(&request, None);
        append_pack(&mut response, &pack, &request);
        assert_eq!(&response[..8], pkt("NAK\n"));

        let mut rest = &response[8..];
        let mut chunks = 0;
        while let Some((pkt, tail)) = next_pkt(rest).unwrap() {
            rest = tail;
            let Pkt::Data(payload) = pkt else {
                break;
            };
            assert_eq!(payload[0], 1);
            assert!(payload.len() <= SIDEBAND_CLASSIC_PAYLOAD + 1);
            chunks += 1;
        }
        assert_eq!(chunks, 2);
        assert_eq!(rest.len(), 0);
    }

    #[test]
    fn writes_raw_pack_without_sideband() {
        let pack = vec![1_u8, 2, 3];
        let mut response = final_ack_prefix(&Request::default(), None);
        append_pack(&mut response, &pack, &Request::default());
        assert_eq!(response, [pkt("NAK\n"), pack].concat());
    }

    /// Мини-репозиторий с одним коммитом, одним деревом и одним блобом.
    #[allow(clippy::default_trait_access)] // тип `parents` живёт в `smallvec`, напрямую не подключён
    fn repo_with_commit() -> (tempfile::TempDir, ObjectId) {
        let dir = tempfile::tempdir().unwrap();
        let repo = gix::init_bare(dir.path()).unwrap();
        let blob = repo.write_blob(b"hello\n").unwrap().detach();
        let tree = repo
            .write_object(&gix::objs::Tree {
                entries: vec![gix::objs::tree::Entry {
                    mode: EntryKind::Blob.into(),
                    filename: "hello.txt".into(),
                    oid: blob,
                }],
            })
            .unwrap()
            .detach();
        let signature = gix::actor::Signature {
            name: "Tester".into(),
            email: "tester@example.com".into(),
            time: gix::date::Time {
                seconds: 0,
                offset: 0,
            },
        };
        let commit = repo
            .write_object(&gix::objs::Commit {
                tree,
                parents: Default::default(),
                author: signature.clone(),
                committer: signature,
                encoding: None,
                message: "init\n".into(),
                extra_headers: Vec::new(),
            })
            .unwrap()
            .detach();
        (dir, commit)
    }

    fn request_body(want: ObjectId, capabilities: &str, tail: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(pkt(&format!("want {want} {capabilities}\n")));
        body.extend(pkt(tail));
        body
    }

    #[test]
    fn handle_returns_pack_after_done() {
        let (dir, commit) = repo_with_commit();
        let body = request_body(
            commit,
            "multi_ack_detailed no-done side-band-64k ofs-delta",
            "done\n",
        );
        let response = handle(dir.path(), &body).expect("upload-pack must succeed");
        assert_eq!(&response[..8], pkt("NAK\n"));

        let mut rest = &response[8..];
        let mut pack = Vec::new();
        while let Some((pkt, tail)) = next_pkt(rest).unwrap() {
            rest = tail;
            if let Pkt::Data(payload) = pkt {
                assert_eq!(payload[0], 1);
                pack.extend_from_slice(&payload[1..]);
            }
        }
        assert_eq!(&pack[..4], b"PACK");
    }

    #[test]
    fn handle_sends_ready_and_pack_in_negotiation_round() {
        let (dir, commit) = repo_with_commit();
        let mut body = request_body(
            commit,
            "multi_ack_detailed no-done side-band-64k ofs-delta",
            &format!("have {commit}\n"),
        );
        body.extend_from_slice(b"0000");
        let response = handle(dir.path(), &body).expect("upload-pack must succeed");

        let expected_prefix = [
            pkt(&format!("ACK {commit} common\n")),
            pkt(&format!("ACK {commit} ready\n")),
            pkt(&format!("ACK {commit}\n")),
        ]
        .concat();
        assert_eq!(&response[..expected_prefix.len()], expected_prefix);
        let rest = &response[expected_prefix.len()..];
        let (first, _after) = next_pkt(rest).unwrap().expect("pack follows");
        let Pkt::Data(payload) = first else {
            panic!("expected a sideband pkt");
        };
        assert_eq!(payload[0], 1);
        assert_eq!(&payload[1..5], b"PACK");
    }

    #[test]
    fn handle_up_to_date_request_returns_empty_body() {
        let (dir, _commit) = repo_with_commit();
        let response = handle(dir.path(), b"00000009done\n0000").expect("must succeed");
        assert_eq!(response.len(), 0);
    }

    #[test]
    fn encodes_pkt_lengths() {
        assert_eq!(encode_length(4), *b"0004");
        assert_eq!(encode_length(0x1_00f), *b"100f");
        let mut out = Vec::new();
        write_pkt(&mut out, b"");
        assert_eq!(out, b"0004");
    }
}
