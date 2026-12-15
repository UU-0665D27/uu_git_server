use crate::validate::parse_repo_path;
use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use gix_packetline::blocking_io::{Writer, encode};
use std::{io::Write, path::Path};
use tracing::{debug, warn};

pub fn handshake(repos_base: &Path, service_str: &str, repo_path: &str) -> Option<Response> {
    if service_str != "git-receive-pack" && service_str != "git-upload-pack" {
        return None;
    }

    let (owner, repo_name) = parse_repo_path(repo_path)?;
    let full_repo_path = repos_base.join(owner).join(repo_name);

    if !full_repo_path.is_dir() {
        warn!("{service_str} handshake requested for nonexistent repo: {repo_path}");
        return Some(
            (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain")],
                "Repository not found",
            )
                .into_response(),
        );
    }

    // Упрощенная обработка ошибки через .ok()?
    let repo = gix::discover(&full_repo_path).ok()?;

    // Использование оператора ? вместо let...else (требование clippy::question_mark)
    let response_body = build_advertisement_body(&repo, service_str)?;

    debug!("Generated native gix advertisement for {}", service_str);

    Some(
        (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    format!("application/x-{service_str}-advertisement"),
                ),
                (
                    header::CACHE_CONTROL,
                    "no-cache, max-age=0, must-revalidate".to_string(),
                ),
            ],
            response_body,
        )
            .into_response(),
    )
}

/// Выделено в отдельную функцию для соблюдения лимита `clippy::too_many_lines` (100 строк)
/// и принципа единственной ответственности (SRP).
fn build_advertisement_body(repo: &gix::Repository, service_str: &str) -> Option<Vec<u8>> {
    let platform = repo.references().ok()?;

    let mut refs: Vec<_> = platform.all().ok()?.filter_map(Result::ok).collect();
    refs.sort_by(|a, b| a.name().as_bstr().cmp(b.name().as_bstr()));

    let refs_len = refs.len();

    let mut writer = Writer::new(Vec::new());

    let service_line = format!("# service={service_str}\n");
    writer.write_all(service_line.as_bytes()).ok()?;
    encode::flush_to_write(writer.inner_mut()).ok()?;

    let caps = if service_str == "git-upload-pack" {
        "multi_ack thin-pack side-band side-band-64k ofs-delta shallow deepen-since deepen-not deepen-relative no-progress include-tag multi_ack_detailed object-format=sha1 agent=gitoxide/0.89.0"
    } else {
        "report-status delete-refs side-band-64k quiet atomic push-options object-format=sha1 agent=gitoxide/0.89.0"
    };

    // ИСПРАВЛЕНИЕ 1: используем if let как выражение для инициализации (clippy::useless_let_if_seq)
    let mut first = if let Ok(head_id) = repo.head_id() {
        // ИСПРАВЛЕНИЕ 2: инлайним переменные в format! (clippy::uninlined_format_args)
        let line = format!("{head_id} HEAD\0{caps}\n");
        writer.write_all(line.as_bytes()).ok()?;
        false
    } else {
        true
    };

    for named_ref in refs {
        let ref_name_owned = named_ref.name().as_bstr().to_owned();
        let ref_name_lossy = String::from_utf8_lossy(&ref_name_owned);

        if ref_name_lossy == "HEAD" {
            continue;
        }

        let target_id = named_ref.into_fully_peeled_id().map_or_else(
            |_| "0000000000000000000000000000000000000000".to_string(),
            |id| id.to_string(),
        );

        let line = if first {
            first = false;
            format!("{target_id} {ref_name_lossy}\0{caps}\n")
        } else {
            format!("{target_id} {ref_name_lossy}\n")
        };

        writer.write_all(line.as_bytes()).ok()?;
    }

    encode::flush_to_write(writer.inner_mut()).ok()?;

    // ИСПРАВЛЕНИЕ 3: инлайним переменные в debug! макросе
    debug!("Included HEAD + {refs_len} refs in advertisement");
    Some(writer.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_returns_none_for_unknown_service() {
        let dir = tempfile::tempdir().unwrap();
        assert!(handshake(dir.path(), "git-unknown", "alice/repo").is_none());
        assert!(handshake(dir.path(), "", "alice/repo").is_none());
    }

    #[test]
    fn handshake_returns_404_for_missing_repo_and_bad_path() {
        let dir = tempfile::tempdir().unwrap();
        for path in ["alice/missing", "../escape", "alice/missing/extra", ""] {
            let response = handshake(dir.path(), "git-upload-pack", path);
            if path == "alice/missing" {
                let response = response.expect("must return 404 for missing repo");
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
            } else if let Some(response) = response {
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
            }
        }
    }
}
