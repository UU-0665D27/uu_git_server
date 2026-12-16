use crate::{
    auth::User, config::Config, get_repos_base, git::pkt_line_err,
    repo_meta::RepositoryMetadataManager, sec::seccomp::setup_seccomp,
};
use bytes::Bytes;
use russh::{
    Channel, ChannelId, Preferred, cipher, kex,
    keys::{PrivateKey, key::safe_rng, ssh_key::LineEnding},
    mac,
    server::{self, Auth, Msg, Session},
};
use std::{
    borrow::Cow,
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::{ChildStdin, Command},
    sync::Mutex,
};
use tracing::{debug, error, info, warn};

const HOST_KEY_PATH: &str = "ssh_host_ed25519_key";

fn load_or_generate_host_key() -> anyhow::Result<PrivateKey> {
    let path = Path::new(HOST_KEY_PATH);
    if path.exists() {
        let key = PrivateKey::read_openssh_file(path)?;
        info!("Loaded host key from {}", HOST_KEY_PATH);
        Ok(key)
    } else {
        let key = PrivateKey::random(&mut safe_rng(), russh::keys::Algorithm::Ed25519)
            .expect("generate host key");
        key.write_openssh_file(path, LineEnding::default())?;
        info!("Generated and saved new host key to {}", HOST_KEY_PATH);
        Ok(key)
    }
}

/// Разбирает команду SSH `exec_request` вида
/// `git-upload-pack '/owner/repo.git'`.
///
/// Чистая функция: проверяет сервис и ровно два безопасных сегмента пути.
#[must_use]
pub fn parse_git_command(cmd: &str) -> Option<(&'static str, String)> {
    let cmd = cmd.trim();
    let (service, rest) = if let Some(r) = cmd.strip_prefix("git-upload-pack") {
        ("upload-pack", r)
    } else {
        let r = cmd.strip_prefix("git-receive-pack")?;
        ("receive-pack", r)
    };

    let path = rest
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .trim_start_matches('/');

    let (owner, repo) = crate::validate::parse_repo_path(path)?;
    Some((service, format!("{owner}/{repo}")))
}

/// Настройки SSH-алгоритмов: только постквантовые гибридные KEX, AEAD-шифр
/// AES-256-GCM и ETM-MAC.
///
/// Классические curve25519-sha256/curve25519-sha256@libssh.org,
/// encrypt-and-MAC hmac-sha2-512/hmac-sha2-256 и chacha20-poly1305
/// намеренно исключены.
fn ssh_preferred() -> Preferred {
    let mut preferred = Preferred::default();
    preferred.kex = Cow::Owned(
        preferred
            .kex
            .iter()
            .filter(|algorithm| {
                **algorithm != kex::CURVE25519 && **algorithm != kex::CURVE25519_PRE_RFC_8731
            })
            .copied()
            .collect(),
    );
    preferred.cipher = Cow::Owned(
        preferred
            .cipher
            .iter()
            .filter(|algorithm| **algorithm != cipher::CHACHA20_POLY1305)
            .copied()
            .collect(),
    );
    preferred.mac = Cow::Owned(
        preferred
            .mac
            .iter()
            .filter(|algorithm| **algorithm != mac::HMAC_SHA512 && **algorithm != mac::HMAC_SHA256)
            .copied()
            .collect(),
    );
    preferred
}

const CONNECTION_BURST: f64 = 20.0;
const CONNECTIONS_PER_SECOND: f64 = 2.0;
const BUCKET_IDLE: Duration = Duration::from_secs(60);
const PRUNE_INTERVAL: Duration = Duration::from_secs(10);
const RATE_LIMIT_BANNER: &[u8] = b"Exceeded MaxStartups\r\n";

struct ConnectionBucket {
    tokens: f64,
    updated_at: Instant,
}

/// Ограничитель частоты новых SSH-подключений по IP (защита от `DHEat`).
struct ConnectionRateLimiter {
    buckets: HashMap<IpAddr, ConnectionBucket>,
    last_prune: Instant,
}

impl ConnectionRateLimiter {
    fn new(now: Instant) -> Self {
        Self {
            buckets: HashMap::new(),
            last_prune: now,
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_prune) >= PRUNE_INTERVAL {
            self.buckets
                .retain(|_, bucket| now.saturating_duration_since(bucket.updated_at) < BUCKET_IDLE);
            self.last_prune = now;
        }
        let bucket = self.buckets.entry(ip).or_insert(ConnectionBucket {
            tokens: CONNECTION_BURST,
            updated_at: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.updated_at)
            .as_secs_f64();
        bucket.tokens = elapsed
            .mul_add(CONNECTIONS_PER_SECOND, bucket.tokens)
            .min(CONNECTION_BURST);
        bucket.updated_at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub async fn run_ssh_server(config_git: Config) -> anyhow::Result<()> {
    let key = load_or_generate_host_key()?;
    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        auth_rejection_time: Duration::from_secs(3),
        auth_rejection_time_initial: Some(Duration::from_secs(0)),
        keys: vec![key],
        preferred: ssh_preferred(),
        ..Default::default()
    });

    let socket = TcpListener::bind((config_git.ssh.host.as_str(), config_git.ssh.port)).await?;
    info!("SSH Git server listening on {:?}", socket);
    let mut limiter = ConnectionRateLimiter::new(Instant::now());
    loop {
        let (mut stream, peer_addr): (tokio::net::TcpStream, SocketAddr) = socket.accept().await?;
        if !limiter.allow(peer_addr.ip(), Instant::now()) {
            warn!("SSH connection rate limit exceeded from {}", peer_addr.ip());
            tokio::spawn(async move {
                let _ = stream.write_all(RATE_LIMIT_BANNER).await;
                let _ = stream.shutdown().await;
            });
            continue;
        }
        let config = config.clone();
        tokio::spawn(async move {
            if let Err(e) = stream.set_nodelay(true) {
                warn!("SSH set_nodelay failed from {peer_addr}: {e:?}");
            }
            let handler = Handler {
                user: None,
                git_stdin: None,
            };
            match server::run_stream(config, stream, handler).await {
                Ok(session) => {
                    if let Err(e) = session.await {
                        error!("SSH session error from {peer_addr}: {e:#?}");
                    }
                }
                Err(e) => error!("SSH session setup error from {peer_addr}: {e:#?}"),
            }
        });
    }
}

struct Handler {
    user: Option<String>,
    git_stdin: Option<Arc<Mutex<Option<ChildStdin>>>>,
}
#[allow(clippy::unused_async_trait_impl)]
impl server::Handler for Handler {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        info!("auth_none user={}", user);
        //SPEC: публичный пользователь может читать публичные репозитории без ключа
        if user == "public" {
            self.user = Some(user.to_string());
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        info!("auth_publickey user={}", user);
        self.user = Some(user.to_string());
        //SPEC: пользователь public имеет read доступ к публичным репозиториям
        if user == "public" {
            return Ok(Auth::Accept);
        }
        let loaded_user = match User::load(&crate::db::get(), user).await {
            Ok(user) => user,
            Err(e) => {
                warn!("Failed to load SSH user={}: {e}", user);
                None
            }
        };
        match loaded_user {
            Some(u) if u.verify_public_key(public_key.public_key) => {
                info!("SSH auth ok for user={}", user);
                Ok(Auth::Accept)
            }
            _ => {
                warn!("SSH auth failed for user={}", user);
                Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }
    }

    //LLM:не удалять
    //    async fn auth_openssh_certificate(
    //        &mut self,
    //        user: &str,
    //        _certificate: &Certificate,
    //    ) -> Result<Auth, Self::Error> {
    //        info!("auth_certificate user={}", user);
    //        self.user = Some(user.to_string());
    //        Ok(Auth::Accept)
    //    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    #[allow(clippy::too_many_lines)]
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data);
        info!("exec_request user={:?} cmd={}", self.user, command);

        let Some((service, repo)) = parse_git_command(&command) else {
            warn!("Unknown or invalid git command: {}", command);
            session.channel_failure(channel)?;
            return Ok(());
        };

        let user = self.user.clone().unwrap_or_else(|| "anonymous".into());
        let owner = repo.split('/').next().unwrap_or("");
        let repo_name = repo.split_once('/').map_or("", |(_, name)| name);
        let full_path: PathBuf = get_repos_base().join(&repo);

        let metadata_mgr = RepositoryMetadataManager::new(crate::db::get());
        let can_read = metadata_mgr
            .can_access(owner, repo_name, Some(&user))
            .await
            .unwrap_or_else(|e| {
                warn!("SSH access check failed for {repo}: {e}");
                false
            });
        if !can_read || !full_path.is_dir() {
            warn!(
                "SSH repository not found or no access: user={} service={} repo={}",
                user, service, repo
            );
            let handle = session.handle();
            session.channel_success(channel)?;
            let _ = session.data(channel, pkt_line_err("Repository not found"));
            let _ = handle.exit_status_request(channel, 1).await;
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        // push только owner и никогда в зеркало
        let is_mirror = service == "receive-pack"
            && metadata_mgr
                .is_mirror(owner, repo_name)
                .await
                .unwrap_or(false);
        if let Some(message) = push_denial(service, &user, owner, is_mirror) {
            warn!(
                "push denied: user={} owner={} repo={} ({message})",
                user, owner, repo
            );
            let handle = session.handle();
            session.channel_success(channel)?;
            let _ = session.data(channel, pkt_line_err(message));
            let _ = handle.exit_status_request(channel, 1).await;
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        info!(
            "Git request: service={} repo={} path={}",
            service,
            repo,
            full_path.display()
        );

        // клиент может слать data
        session.channel_success(channel)?;

        // в exec_request:
        let mut command = Command::new("git");
        command
            .arg(service)
            .arg(&full_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // Клонируем путь для замыкания
        let repo_path_for_child = full_path.clone();

        unsafe {
            command.pre_exec(move || {
                if setup_landlock(&repo_path_for_child).is_err() {
                    libc::exit(3);
                }
                setup_seccomp(SYSCALLS);
                Ok(())
            });
        }

        let mut child = command.spawn()?;

        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();

        let stdin_slot = Arc::new(Mutex::new(Some(stdin)));
        self.git_stdin = Some(stdin_slot.clone());

        let handle = session.handle();
        let ch = channel;

        // git stdout → SSH
        {
            let handle = handle.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match stdout.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if handle
                                .data(ch, Bytes::copy_from_slice(&buf[..n]))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            warn!("git stdout: {e}");
                            break;
                        }
                    }
                }
            });
        }

        // git stderr → лог
        {
            let service = service.to_string();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = stderr.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    warn!(
                        "git {} stderr: {}",
                        service,
                        String::from_utf8_lossy(&buf[..n])
                    );
                }
            });
        }

        // wait → exit-status + eof + close
        {
            let service = service.to_string();
            tokio::spawn(async move {
                let status = child.wait().await;
                match &status {
                    Ok(s) => debug!("git {service} exited: {s}"),
                    Err(e) => warn!("git wait: {e}"),
                }
                let code = status
                    .ok()
                    .and_then(|s| s.code())
                    .unwrap_or(1)
                    .cast_unsigned();
                let _ = handle.exit_status_request(ch, code).await;
                let _ = handle.eof(ch).await;
                let _ = handle.close(ch).await;
                *stdin_slot.lock().await = None;
            });
        }

        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(slot) = &self.git_stdin {
            let mut g = slot.lock().await;
            if let Some(stdin) = g.as_mut()
                && let Err(e) = stdin.write_all(data).await
            {
                warn!("git stdin write: {e}");
                *g = None;
            }
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(slot) = &self.git_stdin {
            let mut g = slot.lock().await;
            if let Some(mut stdin) = g.take() {
                let _ = stdin.shutdown().await;
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(slot) = &self.git_stdin {
            *slot.lock().await = None;
        }
        Ok(())
    }
}

/// Чистая проверка запрета push: только владелец, не `public` и не зеркало.
fn push_denial(service: &str, user: &str, owner: &str, is_mirror: bool) -> Option<&'static str> {
    if service != "receive-pack" {
        return None;
    }
    if is_mirror {
        Some("Push denied: repository is a read-only mirror")
    } else if user == "public" || user != owner {
        Some("Push access denied: not the repository owner")
    } else {
        None
    }
}

fn setup_landlock(repo_path: &PathBuf) -> Result<(), landlock::RulesetError> {
    use landlock::{
        ABI, Access, AccessFs, BitFlags, CreateRulesetError, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetError,
    };
    let abi = ABI::V9;
    let access_all = AccessFs::from_all(abi);

    let mut created = Ruleset::default().handle_access(access_all)?.create()?;

    // Репозиторий – обязательный путь
    let fd = PathFd::new(repo_path)
        .map_err(|_| RulesetError::CreateRuleset(CreateRulesetError::MissingHandledAccess))?;
    created = created.add_rule(PathBeneath::new(fd, access_all))?;

    // Только чтение
    let access_read: BitFlags<AccessFs> = AccessFs::ReadFile.into();
    for path in &[
        "/dev/null",
        "/proc/self/exe",
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/sys/devices/system/cpu/online",
        "/proc/sys/vm/overcommit_memory",
    ] {
        if let Ok(fd) = PathFd::new(path) {
            created = created.add_rule(PathBeneath::new(fd, access_read))?;
        }
    }

    // Чтение и выполнение
    let access_rx = AccessFs::Execute | AccessFs::ReadFile;
    for path in &[
        "/usr/lib",
        "/usr/bin",
        "/lib64",
        "/usr/lib/git-core",
        "/usr/share/locale",
    ] {
        if let Ok(fd) = PathFd::new(path) {
            created = created.add_rule(PathBeneath::new(fd, access_rx))?;
        }
    }
    // Доступ к конкретным конфигурационным файлам git (только чтение)
    if let Ok(home) = std::env::var("HOME") {
        for config_file in &[".gitconfig", ".config/git/config"] {
            let path = std::path::Path::new(&home).join(config_file);
            if let Ok(fd) = PathFd::new(&path) {
                created = created.add_rule(PathBeneath::new(fd, AccessFs::ReadFile))?;
            }
        }
    }
    // Чтение и запись для /dev/null
    let access_read_write = AccessFs::ReadFile | AccessFs::WriteFile;
    if let Ok(fd) = PathFd::new("/dev/null") {
        created = created.add_rule(PathBeneath::new(fd, access_read_write))?;
    }

    let _status = created.restrict_self()?;
    Ok(())
}

pub const SYSCALLS: &[&str] = &[
    "execve",
    "close",
    "write",
    "gettid",
    "getpid",
    "rt_sigprocmask",
    "rt_sigaction",
    "rt_sigreturn",
    "futex",
    "recvfrom",
    "newfstatat",
    "brk",
    "mmap",
    "writev",
    "exit_group",
    "openat",
    "fstat",
    "read",
    "access",
    "arch_prctl",
    "set_tid_address",
    "set_robust_list",
    "rseq",
    "getrandom",
    "mprotect",
    "prlimit64",
    "getcwd",
    "geteuid",
    "chdir",
    "getdents64",
    "uname",
    "pipe2",
    "alarm",
    "munmap",
    "fcntl",
    "madvise",
    "clone3",
    "clone",
    "mkdir",
    "exit",
    "dup2",
    "wait4",
    "rmdir",
    "unlink",
    "tgkill",
    "ioctl",
    "poll",
    "setitimer",
    "pread64",
    "fsync",
    "link",
    "rename",
    "setsid",
    "restart_syscall",
    "dup",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_algorithms_drop_classical_kex_and_non_etm_macs() {
        let preferred = ssh_preferred();
        let kex_names: Vec<&str> = preferred.kex.iter().map(AsRef::as_ref).collect();
        assert!(kex_names.contains(&"mlkem768x25519-sha256"));
        assert!(kex_names.contains(&"sntrup761x25519-sha512"));
        assert!(kex_names.contains(&"sntrup761x25519-sha512@openssh.com"));
        assert!(!kex_names.contains(&"curve25519-sha256"));
        assert!(!kex_names.contains(&"curve25519-sha256@libssh.org"));
        let cipher_names: Vec<&str> = preferred.cipher.iter().map(AsRef::as_ref).collect();
        assert_eq!(cipher_names, vec!["aes256-gcm@openssh.com"]);
        let mac_names: Vec<&str> = preferred.mac.iter().map(AsRef::as_ref).collect();
        assert_eq!(
            mac_names,
            vec![
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
            ]
        );
    }

    #[test]
    fn connection_rate_limiter_bursts_and_refills() {
        let t0 = Instant::now();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let other: IpAddr = "192.0.2.11".parse().unwrap();
        let mut limiter = ConnectionRateLimiter::new(t0);
        for _ in 0..20 {
            assert!(limiter.allow(ip, t0));
        }
        assert!(!limiter.allow(ip, t0));
        // Другой IP имеет свой независимый bucket.
        assert!(limiter.allow(other, t0));
        // 500 мс при 2 соединениях/с дают ровно один токен.
        assert!(limiter.allow(ip, t0 + Duration::from_millis(500)));
        assert!(!limiter.allow(ip, t0 + Duration::from_millis(500)));
        // За длительное время bucket не накапливает больше burst.
        let later = t0 + Duration::from_secs(300);
        for _ in 0..20 {
            assert!(limiter.allow(ip, later));
        }
        assert!(!limiter.allow(ip, later));
    }

    #[tokio::test]
    async fn allows_anonymous_none_auth_only_for_public_user() {
        let mut handler = Handler {
            user: None,
            git_stdin: None,
        };
        let auth = <Handler as server::Handler>::auth_none(&mut handler, "public")
            .await
            .unwrap();
        assert_eq!(auth, Auth::Accept);
        assert_eq!(handler.user.as_deref(), Some("public"));

        let mut handler = Handler {
            user: None,
            git_stdin: None,
        };
        let auth = <Handler as server::Handler>::auth_none(&mut handler, "alice")
            .await
            .unwrap();
        assert!(matches!(auth, Auth::Reject { .. }));
        assert!(handler.user.is_none());
    }

    #[test]
    fn public_cannot_push_to_foreign_repositories() {
        assert_eq!(
            push_denial("receive-pack", "public", "alice", false),
            Some("Push access denied: not the repository owner")
        );
        // Псевдопользователь public не может пушить даже в репозиторий с owner=public.
        assert_eq!(
            push_denial("receive-pack", "public", "public", false),
            Some("Push access denied: not the repository owner")
        );
        // Чтение (upload-pack) не блокируется проверкой push.
        assert_eq!(push_denial("upload-pack", "public", "alice", false), None);
        // Владелец может пушить в свой обычный репозиторий, но не в зеркало.
        assert_eq!(push_denial("receive-pack", "alice", "alice", false), None);
        assert_eq!(
            push_denial("receive-pack", "alice", "alice", true),
            Some("Push denied: repository is a read-only mirror")
        );
        // Чужой пользователь тоже не может пушить.
        assert_eq!(
            push_denial("receive-pack", "bob", "alice", false),
            Some("Push access denied: not the repository owner")
        );
    }

    #[test]
    fn parses_valid_upload_and_receive_pack() {
        assert_eq!(
            parse_git_command("git-upload-pack '/alice/repo.git'"),
            Some(("upload-pack", "alice/repo.git".to_string()))
        );
        assert_eq!(
            parse_git_command("git-receive-pack \"alice/repo.git\""),
            Some(("receive-pack", "alice/repo.git".to_string()))
        );
        assert_eq!(
            parse_git_command("  git-upload-pack alice/repo  "),
            Some(("upload-pack", "alice/repo".to_string()))
        );
    }

    #[test]
    fn rejects_unknown_services_and_bad_paths() {
        for cmd in [
            "",
            "git-upload-pack",
            "git-upload-pack alice",
            "git-upload-pack alice/repo/extra",
            "git-upload-pack ../secret",
            "git-upload-pack alice/..",
            "git-upload-pack alice/repo\u{0}",
            "git-upload-pack alice/repo with space",
            "cat /etc/passwd",
            "git-upload-pack' alice/repo",
            "git-upload-pack; rm -rf /",
        ] {
            assert!(parse_git_command(cmd).is_none(), "{cmd:?}");
        }
    }
}
