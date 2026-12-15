use crate::{git::default_branch, validate::parse_repo_path};
use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use gix::{ObjectId, objs::Kind};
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

    let repo = gix::discover(&full_repo_path).ok()?;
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

/// Объявить клиенту только те возможности, которые сервер действительно реализует.
fn capabilities(service_str: &str) -> String {
    let agent = concat!("agent=uu_git_server/", env!("CARGO_PKG_VERSION"));
    if service_str == "git-upload-pack" {
        format!("multi_ack_detailed no-done side-band-64k ofs-delta object-format=sha1 {agent}")
    } else {
        format!(
            "report-status delete-refs side-band-64k quiet atomic push-options object-format=sha1 {agent}"
        )
    }
}

/// Выделено в отдельную функцию для соблюдения лимита `clippy::too_many_lines` (100 строк)
/// и принципа единственной ответственности (SRP).
fn build_advertisement_body(repo: &gix::Repository, service_str: &str) -> Option<Vec<u8>> {
    let platform = repo.references().ok()?;

    let mut refs: Vec<_> = platform.all().ok()?.filter_map(Result::ok).collect();
    refs.sort_by(|a, b| a.name().as_bstr().cmp(b.name().as_bstr()));

    let refs_len = refs.len();
    let capabilities = capabilities(service_str);

    let mut writer = Writer::new(Vec::new());

    let service_line = format!("# service={service_str}\n");
    writer.write_all(service_line.as_bytes()).ok()?;
    encode::flush_to_write(writer.inner_mut()).ok()?;

    let mut advertised = if let Ok(head_id) = repo.head_id() {
        let line = format!("{} HEAD\0{capabilities}\n", head_id.detach());
        writer.write_all(line.as_bytes()).ok()?;
        true
    } else if let Some(branch) = default_branch::resolve(repo) {
        // `HEAD` указывает на несуществующую ветку (обычно `main`), но в
        // репозитории есть реальные ветки. Рекламируем рабочую ветку как
        // `HEAD`, иначе `git clone` не сможет сделать checkout.
        let symref = if branch.full_name.starts_with("refs/") {
            format!(" symref={}", branch.symref())
        } else {
            String::new()
        };
        let line = format!("{} HEAD\0{capabilities}{symref}\n", branch.commit_id);
        writer.write_all(line.as_bytes()).ok()?;
        true
    } else {
        false
    };

    for named_ref in refs {
        let name = named_ref.name().as_bstr().to_owned();
        if name == "HEAD" {
            continue;
        }
        // Символические ссылки (кроме HEAD) клиенту не нужны.
        let Some(id) = named_ref.try_id() else {
            continue;
        };
        let target = id.detach();
        let name = String::from_utf8_lossy(&name);

        let line = if advertised {
            format!("{target} {name}\n")
        } else {
            format!("{target} {name}\0{capabilities}\n")
        };
        writer.write_all(line.as_bytes()).ok()?;
        advertised = true;

        if let Some(peeled) = peel_annotated_tag(repo, target) {
            let line = format!("{peeled} {name}^{{}}\n");
            writer.write_all(line.as_bytes()).ok()?;
        }
    }

    if !advertised {
        // Пустой репозиторий: без псевдо-ссылки клиент не увидит capability.
        let null = repo.object_hash().null();
        let line = format!("{null} capabilities^{{}}\0{capabilities}\n");
        writer.write_all(line.as_bytes()).ok()?;
    }

    encode::flush_to_write(writer.inner_mut()).ok()?;

    debug!("Included HEAD + {refs_len} refs in advertisement");
    Some(writer.into_inner())
}

/// Полностью развернуть аннотированный тег до объекта, на который он указывает.
fn peel_annotated_tag(repo: &gix::Repository, id: ObjectId) -> Option<ObjectId> {
    let mut current = id;
    let mut peeled = None;
    while let Ok(object) = repo.find_object(current) {
        if object.kind != Kind::Tag {
            break;
        }
        current = object.try_into_tag().ok()?.target_id().ok()?.detach();
        peeled = Some(current);
    }
    peeled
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

    #[tokio::test]
    async fn empty_repository_advertises_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("alice/repo");
        gix::init_bare(&repo_dir).unwrap();

        let response = handshake(dir.path(), "git-upload-pack", "alice/repo")
            .expect("empty repo must produce an advertisement");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);

        assert!(text.contains("capabilities^{}"), "got: {text}");
        assert!(text.contains("side-band-64k"));
        assert!(text.contains("multi_ack_detailed"));
        assert!(text.contains("no-done"));
    }

    #[tokio::test]
    async fn dangling_head_advertises_existing_branch_as_head() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("alice/repo");
        let repo = gix::init_bare(&repo_dir).unwrap();

        let tree = repo
            .write_object(gix::objs::Tree::default())
            .unwrap()
            .detach();
        let commit = repo
            .new_commit("initial", tree, gix::commit::NO_PARENT_IDS)
            .unwrap()
            .id;
        repo.reference(
            "refs/heads/master",
            commit,
            gix::refs::transaction::PreviousValue::MustNotExist,
            "",
        )
        .unwrap();
        // Так выглядит репозиторий, созданный с `init.defaultBranch=main`,
        // в который запушили только `master`.
        std::fs::write(repo_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let response = handshake(dir.path(), "git-upload-pack", "alice/repo")
            .expect("must advertise dangling-head repo");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&body);

        assert!(
            text.contains(&format!("{commit} HEAD\0")),
            "HEAD must point at the existing branch: {text}"
        );
        assert!(
            text.contains("symref=HEAD:refs/heads/master"),
            "must advertise symref to the real branch: {text}"
        );
        assert!(text.contains("refs/heads/master"), "got: {text}");
    }

    #[test]
    fn upload_pack_does_not_advertise_unsupported_features() {
        let capabilities = capabilities("git-upload-pack");
        for unsupported in [
            "thin-pack",
            "shallow",
            "deepen-since",
            "deepen-not",
            "include-tag",
        ] {
            assert!(
                !capabilities.contains(unsupported),
                "must not advertise {unsupported}: {capabilities}"
            );
        }
        assert!(capabilities.contains("multi_ack_detailed"));
        assert!(capabilities.contains("no-done"));
        assert!(capabilities.contains("side-band-64k"));
        assert!(capabilities.contains("ofs-delta"));
    }
}
