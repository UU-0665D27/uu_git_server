# AGENTS.md

## Project layout and model

- Single Rust binary (`uu_git_server`, edition 2024, tokio). `src/main.rs` initializes logging, connects to MongoDB, migrates legacy files, then starts two servers concurrently: HTTP server (`[http] host/port`, default `127.0.0.1:8080`) serving both Git Smart HTTP and GUI/management API, and SSH server (`[ssh] host/port`, default `127.0.0.1:2222`). The process exits if any server task stops (`tokio::select!`).
- Bare repositories live at `<repos_base>/<owner>/<repo>`. Repositories are created explicitly via the authenticated GUI form `POST /repos` (`src/git/create_bare_repo.rs`); there is **no lazy auto-create on push**. Reads and pushes to missing repos must return `404` (HTTP) or pkt-line `ERR Repository not found` (SSH).
- Users are stored in MongoDB collection `users` (`_id` = username, `username`, Argon2 `password_hash`, `public_keys` OpenSSH strings, `is_admin` bool). `src/auth.rs` handles load/create/verify plus admin helpers (`create_with_role`, `list_all`, `set_password`, `set_admin`, `add_public_key`, `remove_public_key`, `ensure_admin`). Web `/register` is the only self-service path; an admin may create/reset users via `/admin`. There is no separate CLI tool (single binary).
- Repository metadata is stored in MongoDB collection `repo_metadata` (`_id` = `owner/repo`, `owner`, `repo`, `visibility` default `public`, `collaborators`, optional `mirror`). `src/repo_meta.rs` owns access checks and mirror CRUD (`set_mirror`, `remove_mirror`, `update_mirror_status`, `list_enabled_mirrors`, `is_mirror`, `delete_metadata`); `metadata_allows` is the pure rule: public => anyone, private => owner or collaborator, and admins can read everything. Push remains owner-only.
- MongoDB config lives in `[mongodb]` (`host`, `port`, `db`, `user`, `password`, `auth_source`); `src/db.rs` builds `ClientOptions` with a `mongodb::options::Credential` when `user` is non-empty. Startup calls `db::init(&config)` then migrates legacy `users/*.json` and `.repo-config` via `$setOnInsert` (does not overwrite Mongo docs or delete legacy files). MongoDB is required to start.
- GUI/API auth uses session cookies via `/login` (MongoDB `sessions` collection, TTL-indexed via `expires_at`); Git HTTP uses Basic Auth; SSH uses public keys; SSH user `public` needs no user document. Logging uses `RUST_LOG` JSON (`EnvFilter::from_default_env()`); there is no `log_level` config field.

## Goal: drop the system `git` binary

- Long-term goal: serve every Git protocol operation from `gix` / `gix-pack` in-process. No `git` subprocess, no `/usr/bin/git`, and no Landlock/seccomp scaffolding that exists only to sandbox it.
- The migration is incremental: one transport or operation at a time, and every step must keep real Git clients working (`git clone`, `git fetch`, `git push`).
- Already native: HTTP ref advertisement (`src/web/handshake.rs`), HTTP `upload-pack` (clone/fetch) in `src/web/upload_pack.rs`, and upstream fetch for pull-mirrors (`src/mirror.rs`).
- Native `upload-pack` speaks protocol v0 only, advertises `multi_ack_detailed no-done side-band-64k ofs-delta object-format=sha1`, and builds packs with `gix::odb::pack::data::output` (`count::objects` with `TreeContents`, `entry::iter_from_counts`, `bytes::FromEntriesIter`). It deliberately does not support shallow/partial (`deepen-*`, `filter`, `thin-pack`, `include-tag`): requests asking for them get a pkt-line `ERR`, and clients that require them (`git clone --depth`, `--filter`) fail before the request.
- Native `upload-pack` ignores client `have`s when building the pack: every fetch sends all objects reachable from the `want`s (correct but not incremental). Negotiation replies still use `ACK ... common` / `ACK ... ready` per `multi_ack_detailed`, plus `no-done` for stateless RPC; a request without `want`s (client already up to date) gets an empty `200` body.
- Still subprocess-based: HTTP `receive-pack` (push) in `src/web/mod.rs::handle_receive_pack`, and both services in `src/ssh.rs`. Do not port push before a safe in-process path exists for unpacking the received pack, connectivity checking and atomic ref updates.
- When a piece becomes native, delete the sandbox code it needed (`src/web/gitseccomp.rs`, Landlock rulesets, seccomp allowlists) instead of keeping it "just in case".
- Ref advertisement must list only capabilities this server actually implements. Do not advertise `thin-pack`, `shallow`, `deepen-*`, `filter` or `include-tag` for a service that does not handle them.

## Commands

- `cargo check`
- `cargo clippy --all-targets` — mandatory lint gate; `all`, `pedantic`, `nursery`, `perf` are denied in both `Cargo.toml` and `src/main.rs`.
- `cargo test` — unit tests live next to the code (config parsing, templates escaping, native upload-pack framing, default-branch resolution, mirrors).
- `cargo build --release` produces `target/release/uu_git_server`.
- Run from the repo root: `config.toml`, `ssh_host_ed25519_key` resolve relative to CWD; config is organized into `[general]`, `[http]`, `[ssh]`, `[mongodb]`, `[admin]`, `[mirror]`. Local runtime verification needs a running MongoDB (`mongod` is installed; workspace `config.toml` expects default localhost unless changed). Use a temporary `mongod` on another port plus a temp `config.toml` in `/tmp/opencode/...` for E2E; never touch the live instance on `27017` or `data/`.

## Transport-specific behavior

- HTTP Git (`src/web/mod.rs`, `src/web/handshake.rs`, `src/web/upload_pack.rs`): Basic Auth, read check via async `repo_meta`; push owner-only. Ref advertisement and `upload-pack` (clone/fetch) are native `gix`; only `receive-pack` (push) still spawns `/usr/bin/git receive-pack --stateless-rpc` with the body on stdin. Missing repo and unauthorized private repo both yield `404 Repository not found` (no existence disclosure); a request with no `want`s (client up to date) returns an empty `200`.
- SSH Git (`src/ssh.rs`, `russh`): `exec_request` accepts only `git-upload-pack`/`git-receive-pack` for paths with exactly two segments. It calls async `can_access` and checks repo existence before push-owner checks; unauthorized private repos and missing repos return the same `ERR Repository not found` (do not reveal private repo existence). Denials intentionally use `channel_success` -> pkt-line `ERR` -> `exit_status 1` -> `eof`/`close`; do not replace with `channel_failure`, which hides the error text from git clients. `[ssh] host/port` from config is used (SSH now respects host instead of binding all interfaces).
- GUI (`src/web/gui/mod.rs`): Askama templates in `templates/gui/` compile at build time relative to repo root. Dashboard filters private repos by `repo_metadata`; authenticated users see own repos plus public/collaborator repos, anonymous users see only public. Private collaborator links use the actual username for SSH; public links use `public`. Dashboard has a create-repo form (`POST /repos`).
- Language chips (`src/web/gui/repos.rs`): detected from filenames across `HEAD` (cached by tree id), `.h` headers count as C++ when the repo has C++ sources (otherwise C), and only languages with at least 5% of detected files are shown (`MIN_LANGUAGE_SHARE_PERCENT`), sorted by descending share and rendered with a rounded percentage next to the chip. This intentionally hides incidental files such as a single Go wrapper or `Dockerfile` in a C++ project; do not revert to listing every extension.
- `/api/repo/{owner}/{repo}/...` endpoints run on the combined HTTP server (`http.port`), require session cookie. They return `404 Repository not found` when the repo dir is missing or when a non-owner requests a private repo without access (no existence disclosure); non-owner on a public/accessible repo gets `403`. Validate owner/repo path segments before any filesystem access.
- Default branch (`src/git/default_branch.rs`): `HEAD` may point at a branch that does not exist (repo created with `init.defaultBranch=main`, only `master` pushed). Resolution rule: use `HEAD`'s target when it resolves; otherwise pick `master`, then `main`, then the alphabetically first existing branch. The GUI/`scan_repos` and native HTTP advertisement use this (advertisement emits `HEAD` for the real branch plus `symref=HEAD:refs/heads/<name>`), so clone checks out a branch instead of warning. SSH still spawns system `git`, which has no such fallback; do not add HEAD rewriting hacks until SSH becomes native.
- Push to a mirror is denied: HTTP returns `403` with `Push denied: repository is a read-only mirror`; SSH sends pkt-line `ERR Push denied: repository is a read-only mirror`. Mirror sync itself is native `gix` (`src/mirror.rs`), never a `git fetch` subprocess.

## Admin and pull mirrors

- `[admin] username/password` creates/updates an administrator at startup via `ensure_admin` (password is only used on creation; later web changes are not overwritten). `is_admin` lives in Mongo. Admins can read every repo (including private), open any repo settings, change visibility, delete repos, manage users/keys/passwords/admins, and trigger mirror syncs. Dashboard and repo pages show an "Админка" link when `is_admin`.
- GUI routes: `/admin`, `POST /admin/users`, `POST /admin/users/{u}/password|admin|keys|keys/delete`, `POST /admin/repos/{owner}/{repo}/delete|mirror/sync`. Repo-owned routes: `POST /repo/{owner}/{repo}/settings/mirror|mirror/delete|mirror/sync|delete`.
- `[mirror] interval_minutes/tick_seconds/enabled` configures the scheduler; per-repo `interval_minutes` overrides it. Start time is spread deterministically by hashing `owner/repo` (`stable_jitter`), and a single `tokio::sync::Mutex` (`MIRROR_LOCK`) serializes background and manual syncs.
- `MirrorConfig` fields: `url`, `username`, `password`, `enabled`, `interval_minutes: Option<u64>`, `last_sync_at`, `last_result`, `last_error`. An empty password in the settings form keeps the stored password; status fields survive settings updates. Mirror fetch is force-push of `refs/heads/*` and `refs/tags/*` (`Tags::None` + explicit tag refspec), then `prune_missing_refs` deletes local branches/tags absent from `outcome.ref_map.remote_refs`, and `update_head` follows upstream `HEAD`.
- Mirrors are read-only for clients: `can_access` still grants reads, but both HTTP and SSH deny `receive-pack`. Never let push auto-create or update a mirror.

## Sandbox constraints (Linux-only)

- This section exists only because Git still runs as a child process (`receive-pack` over HTTP, and both services over SSH); it should shrink as the "drop the system git" goal progresses.
- Git child processes run under Landlock + seccomp before exec, with separate implementations: HTTP (`src/web/mod.rs` + `src/web/gitseccomp.rs`) and SSH (`src/ssh.rs::setup_landlock` + its own `SYSCALLS`). New git operations may require adding syscall names to both allowlists and paths to both Landlock rulesets.
- HTTP Landlock uses `ABI::from(9999)` and hardcodes `/usr/bin/git` plus `/home/u_uu/.gitconfig`; SSH uses `ABI::V9` and resolves `git` from `PATH`. Running git operations locally requires kernel Landlock ABI V9 support; otherwise sandbox setup fails.

## Workspace hygiene

- `data/`, `users/`, `config.toml`, `ssh_host_ed25519_key`, and `target/` are gitignored; the workspace contains live data/config. Do not commit or destructively modify them.
