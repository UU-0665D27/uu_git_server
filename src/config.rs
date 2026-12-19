use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tracing::info;

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub ssh: SshConfig,
    #[serde(default)]
    pub mongodb: MongoConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub mirror: MirrorGlobalConfig,
    #[serde(default)]
    pub gpg: GpgConfig,
}

/// Настройки поиска GPG-ключей на keyserver'ах.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct GpgConfig {
    /// Базовые URL keyserver'ов с HKP-совместимым `/pks/lookup`.
    /// Пустой список отключает внешний поиск ключей.
    #[serde(default = "default_gpg_keyservers")]
    pub keyservers: Vec<String>,
    /// Прокси для запросов к keyserver'ам.
    #[serde(default)]
    pub proxy: GpgProxyConfig,
}

impl Default for GpgConfig {
    fn default() -> Self {
        Self {
            keyservers: default_gpg_keyservers(),
            proxy: GpgProxyConfig::default(),
        }
    }
}

/// Настройки прокси для HTTP-запросов к GPG keyserver'ам.
#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct GpgProxyConfig {
    /// Использовать ли прокси. При `false` запросы идут напрямую.
    #[serde(default)]
    pub enabled: bool,
    /// Прокси в порядке приоритета: `http://...`, `https://...`,
    /// `socks4://...`, `socks4a://...`, `socks5://...`, `socks5h://...`.
    #[serde(default)]
    pub urls: Vec<String>,
}

/// Аккаунт администратора, создаваемый при старте, если его ещё нет.
///
/// Пароль из конфига используется только при создании пользователя:
/// смена пароля через веб не перезаписывается при следующем запуске.
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct AdminConfig {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

/// Глобальные настройки зеркал (pull).
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct MirrorGlobalConfig {
    /// Интервал по умолчанию для репозиториев без собственного значения.
    #[serde(default = "default_mirror_interval_minutes")]
    pub interval_minutes: u64,
    /// Как часто фоновый планировщик проверяет, какие зеркала пора обновлять.
    #[serde(default = "default_mirror_tick_seconds")]
    pub tick_seconds: u64,
    /// Глобальный выключатель фоновой синхронизации.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct GeneralConfig {
    #[serde(default = "default_repos_base")]
    pub repos_base: PathBuf,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HttpConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_http_port")]
    pub port: u16,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SshConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct MongoConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_mongodb_port")]
    pub port: u16,
    #[serde(default = "default_mongodb_db")]
    pub db: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_mongodb_auth_source")]
    pub auth_source: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            repos_base: default_repos_base(),
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_http_port(),
        }
    }
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_ssh_port(),
        }
    }
}

impl Default for MongoConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_mongodb_port(),
            db: default_mongodb_db(),
            user: String::new(),
            password: String::new(),
            auth_source: default_mongodb_auth_source(),
        }
    }
}

impl Default for MirrorGlobalConfig {
    fn default() -> Self {
        Self {
            interval_minutes: default_mirror_interval_minutes(),
            tick_seconds: default_mirror_tick_seconds(),
            enabled: default_true(),
        }
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_repos_base() -> PathBuf {
    PathBuf::from("/tmp/git-server")
}

const fn default_http_port() -> u16 {
    8080
}

const fn default_ssh_port() -> u16 {
    2222
}

const fn default_mongodb_port() -> u16 {
    27017
}

const fn default_mirror_interval_minutes() -> u64 {
    60
}

const fn default_mirror_tick_seconds() -> u64 {
    30
}

const fn default_true() -> bool {
    true
}

fn default_gpg_keyservers() -> Vec<String> {
    vec![
        //        "hkp://pgp.circl.lu".to_string(),
        //        "hkp://pks.gpg.cz".to_string(),
        //        "hkp://minsky.surfnet.nl".to_string(),
        //        "hkp://keyserver.pramberger.at".to_string(),
        //        "hkp://pgp.cns.ualberta.ca".to_string(),
        "https://keyserver.pgp.com".to_string(),
        "http://gpg-keyserver.de".to_string(),
        "https://pgp.surfnet.nl".to_string(),
        "https://keys.openpgp.org".to_string(),
        "https://keyserver.ubuntu.com".to_string(),
    ]
}

fn default_mongodb_db() -> String {
    "uu_git_server".to_string()
}

fn default_mongodb_auth_source() -> String {
    "admin".to_string()
}

/// Разбирает TOML-конфигурацию. Выделено отдельно для тестируемости.
pub fn parse_config(content: &str) -> Result<Config, toml::de::Error> {
    toml::from_str(content)
}

/// Загружает конфигурацию из первого найденного файла config.toml.
/// Если ни один не найден, создаёт config.toml в текущей директории со значениями по умолчанию.
pub fn load_or_create_config() -> Config {
    let config_paths = [
        Some(PathBuf::from("config.toml")),
        Some(PathBuf::from("/etc/uu_git_server/config.toml")),
    ];

    for path in config_paths.into_iter().flatten() {
        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(content) => match parse_config(&content) {
                    Ok(cfg) => {
                        info!("Loaded config from {}", path.display());
                        return cfg;
                    }
                    Err(e) => {
                        eprintln!("Error parsing config {}: {}", path.display(), e);
                    }
                },
                Err(e) => {
                    eprintln!("Error reading config {}: {}", path.display(), e);
                }
            }
        }
    }

    let default_config = Config::default();
    let toml_string = toml::to_string_pretty(&default_config).unwrap();
    let default_path = PathBuf::from("config.toml");
    if let Err(e) = std::fs::write(&default_path, toml_string) {
        eprintln!(
            "Failed to create default config at {}: {}",
            default_path.display(),
            e
        );
    } else {
        info!("Created default config at {}", default_path.display());
    }
    default_config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_empty_config_uses_defaults() {
        let cfg = parse_config("").unwrap();
        assert_eq!(cfg.http.host, "127.0.0.1");
        assert_eq!(cfg.http.port, 8080);
        assert_eq!(cfg.ssh.port, 2222);
        assert_eq!(cfg.mongodb.port, 27017);
        assert_eq!(cfg.mongodb.db, "uu_git_server");
        assert_eq!(cfg.mongodb.auth_source, "admin");
        assert_eq!(cfg.general.repos_base, PathBuf::from("/tmp/git-server"));
        assert_eq!(cfg.admin.username, "");
        assert_eq!(cfg.admin.password, "");
        assert_eq!(cfg.mirror.interval_minutes, 60);
        assert_eq!(cfg.mirror.tick_seconds, 30);
        assert!(cfg.mirror.enabled);
        assert_eq!(
            cfg.gpg.keyservers,
            vec![
                "https://keyserver.pgp.com".to_string(),
                "http://gpg-keyserver.de".to_string(),
                "https://pgp.surfnet.nl".to_string(),
                "https://keys.openpgp.org".to_string(),
                "https://keyserver.ubuntu.com".to_string()
            ]
        );
        assert!(!cfg.gpg.proxy.enabled);
        assert_eq!(cfg.gpg.proxy.urls, Vec::<String>::new());
    }

    #[test]
    fn parse_full_config_sections() {
        let cfg = parse_config(
            r#"
            [general]
            repos_base = "/srv/repos"

            [http]
            host = "0.0.0.0"
            port = 9080

            [ssh]
            host = "0.0.0.0"
            port = 2223

            [mongodb]
            host = "db.local"
            port = 27018
            db = "git"
            user = "app"
            password = "secret"
            auth_source = "admin"

            [admin]
            username = "root"
            password = "admin-password"

            [mirror]
            interval_minutes = 15
            tick_seconds = 5
            enabled = false

            [gpg]
            keyservers = ["https://keys.example.test", "http://127.0.0.1:11371"]

            [gpg.proxy]
            enabled = true
            urls = ["socks5h://127.0.0.1:1080", "http://127.0.0.1:3128"]
            "#,
        )
        .unwrap();
        assert_eq!(cfg.general.repos_base, PathBuf::from("/srv/repos"));
        assert_eq!(cfg.http.host, "0.0.0.0");
        assert_eq!(cfg.http.port, 9080);
        assert_eq!(cfg.ssh.port, 2223);
        assert_eq!(cfg.mongodb.host, "db.local");
        assert_eq!(cfg.mongodb.port, 27018);
        assert_eq!(cfg.mongodb.db, "git");
        assert_eq!(cfg.mongodb.user, "app");
        assert_eq!(cfg.mongodb.password, "secret");
        assert_eq!(cfg.mongodb.auth_source, "admin");
        assert_eq!(cfg.admin.username, "root");
        assert_eq!(cfg.admin.password, "admin-password");
        assert_eq!(cfg.mirror.interval_minutes, 15);
        assert_eq!(cfg.mirror.tick_seconds, 5);
        assert!(!cfg.mirror.enabled);
        assert_eq!(
            cfg.gpg.keyservers,
            vec![
                "https://keys.example.test".to_string(),
                "http://127.0.0.1:11371".to_string()
            ]
        );
        assert!(cfg.gpg.proxy.enabled);
        assert_eq!(
            cfg.gpg.proxy.urls,
            vec![
                "socks5h://127.0.0.1:1080".to_string(),
                "http://127.0.0.1:3128".to_string()
            ]
        );
    }

    #[test]
    fn parse_invalid_config_returns_error() {
        assert!(parse_config("not valid toml = [").is_err());
    }
}
