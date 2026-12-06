use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

use crate::config_file::{self, ByteSize, ConfigError, FileConfig, TimeSpan};

#[derive(Debug, Clone)]
pub struct SmtpRelayConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub tls_mode: String, // "starttls" or "smtps"
}

/// How the HTTP server identifies users.
///
/// - `Header`: trust a fronting gateway (nginx `auth_request`, oauth2-proxy,
///   Authentik, ...) that authenticates the request and injects the identity
///   headers. Optionally guarded by a shared secret.
/// - `None`: no authentication at all; every request is served as a single
///   fixed user. Only safe when the listener is unreachable by untrusted
///   parties (loopback, private network, firewall).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Header,
    None,
}

impl AuthMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "header" => Some(AuthMode::Header),
            "none" => Some(AuthMode::None),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AuthMode::Header => "header",
            AuthMode::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub mode: AuthMode,
    /// Identity header names; case-insensitive.
    pub user_header: String,
    pub name_header: String,
    pub internal_header: String,
    /// Fixed identity used by `AuthMode::None`.
    pub anonymous_user_id: String,
    pub anonymous_user_name: String,
    /// Escape hatch allowing `AUTH_MODE=none` on a non-loopback HTTP bind.
    pub allow_non_loopback: bool,
    /// Escape hatch allowing `AUTH_MODE=header` on a non-loopback HTTP bind without `INTERNAL_AUTH_TOKEN`.
    pub allow_header_without_internal_token: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mode: AuthMode::Header,
            user_header: "X-Auth-User".to_string(),
            name_header: "X-Auth-Name".to_string(),
            internal_header: "X-Internal-Auth".to_string(),
            anonymous_user_id: "anonymous".to_string(),
            anonymous_user_name: "Anonymous".to_string(),
            allow_non_loopback: false,
            allow_header_without_internal_token: false,
        }
    }
}

impl AuthConfig {
    /// Resolve the auth configuration from environment overrides, then the
    /// file section, then the defaults.
    fn resolve(env: &Env<'_>, file: &config_file::AuthSection) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        Ok(Self {
            mode: auth_mode(env, file.mode.as_deref())?,
            user_header: pick(
                env.trimmed("AUTH_USER_HEADER"),
                file.user_header
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_string),
                || defaults.user_header.clone(),
            ),
            name_header: pick(
                env.trimmed("AUTH_NAME_HEADER"),
                file.name_header
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_string),
                || defaults.name_header.clone(),
            ),
            internal_header: pick(
                env.trimmed("INTERNAL_AUTH_HEADER"),
                file.internal_header
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_string),
                || defaults.internal_header.clone(),
            ),
            anonymous_user_id: pick(
                env.trimmed("AUTH_ANONYMOUS_USER_ID"),
                file.anonymous_user_id
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_string),
                || defaults.anonymous_user_id.clone(),
            ),
            anonymous_user_name: pick(
                env.trimmed("AUTH_ANONYMOUS_USER_NAME"),
                file.anonymous_user_name
                    .as_deref()
                    .map(str::trim)
                    .map(str::to_string),
                || defaults.anonymous_user_name.clone(),
            ),
            allow_non_loopback: pick(
                env.flag("AUTH_NONE_ALLOW_NON_LOOPBACK")?,
                file.allow_none_non_loopback,
                || false,
            ),
            allow_header_without_internal_token: pick(
                env.flag("AUTH_HEADER_ALLOW_NO_INTERNAL_TOKEN")?,
                file.allow_header_without_internal_token,
                || false,
            ),
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        for (label, name) in [
            ("AUTH_USER_HEADER", &self.user_header),
            ("AUTH_NAME_HEADER", &self.name_header),
            ("INTERNAL_AUTH_HEADER", &self.internal_header),
        ] {
            if !is_valid_header_name(name) {
                return Err(format!(
                    "invalid {label} '{name}': not a valid HTTP header name"
                ));
            }
        }
        if !is_valid_user_id(&self.anonymous_user_id) {
            return Err(format!(
                "invalid AUTH_ANONYMOUS_USER_ID '{}': must be 1-64 chars of [A-Za-z0-9._@-]",
                self.anonymous_user_id
            ));
        }
        if self.anonymous_user_name.is_empty() {
            return Err("AUTH_ANONYMOUS_USER_NAME must not be empty".to_string());
        }
        Ok(())
    }
}

/// User IDs are opaque gateway identifiers: 1-64 chars, restricted to a safe
/// charset so they can be used in SQL keys and in-memory maps unchanged.
/// Accepts numeric OAuth IDs, Keycloak `sub` UUIDs, usernames and emails.
pub fn is_valid_user_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Every environment variable the loader reads.
///
/// The loader reads this list once into a map, so a key is consulted whether or
/// not a config file sets the same value, and the "nothing was dropped" test can
/// compare the list against the documented set.
pub const ENV_KEYS: &[&str] = &[
    // Server
    "MAIL_DOMAIN",
    "SMTP_HOSTNAME",
    "SMTP_BIND",
    "HTTP_BIND",
    "DATA_DIR",
    "PUBLIC_ORIGIN",
    "ALLOWED_HOSTS",
    "RUST_LOG",
    // TLS
    "TLS_CERT_PATH",
    "TLS_KEY_PATH",
    // Auth
    "AUTH_MODE",
    "AUTH_USER_HEADER",
    "AUTH_NAME_HEADER",
    "INTERNAL_AUTH_HEADER",
    "AUTH_ANONYMOUS_USER_ID",
    "AUTH_ANONYMOUS_USER_NAME",
    "AUTH_NONE_ALLOW_NON_LOOPBACK",
    "AUTH_HEADER_ALLOW_NO_INTERNAL_TOKEN",
    "INTERNAL_AUTH_TOKEN",
    // Retention
    "UNREAD_TTL_SECS",
    "READ_TTL_SECS",
    "PERMANENT_UNREAD_TTL_SECS",
    "PERMANENT_READ_TTL_SECS",
    "MAX_LOCK_HORIZON_SECS",
    "LOCK_DURATION_SECS",
    "IDLE_UNLOCKED_TTL_SECS",
    "TOMBSTONE_TTL_SECS",
    // Limits
    "MAX_MESSAGE_BYTES",
    "MAX_RECIPIENTS",
    "MAX_TOTAL_BYTES",
    "MAX_UNCLAIMED_BYTES",
    "MAX_UNCLAIMED_MESSAGES",
    "MAX_MESSAGES_PER_ADDRESS",
    "MAX_BYTES_PER_ADDRESS",
    "MAX_LOCKS_PER_USER",
    "MAX_PERMANENT_PER_USER",
    "MAX_CONNS_PER_IP",
    "MAX_SMTP_CONNS_GLOBAL",
    "MAX_SMTP_INFLIGHT_BYTES",
    "MAX_MSGS_PER_IP_PER_MIN",
    "MAX_MSGS_PER_IP_PER_DAY",
    "MAX_BYTES_PER_IP_PER_DAY",
    "MAX_HTTP_RENDER_INFLIGHT_BYTES",
    "MAX_SSE_PER_USER",
    "MAX_PASSWORD_CONCURRENCY",
    // Forwarding
    "ENABLE_EMAIL_FORWARDING",
    "ENABLE_DISCORD_FORWARDING",
    "VERIFY_TOKEN_TTL_SECS",
    "MAX_VERIFY_EMAILS_PER_DAY",
    "MAX_FORWARD_BYTES",
    "MAX_FORWARD_INFLIGHT_BYTES",
    "MAX_RELAY_EMAILS_PER_DAY",
    // Outbound relay
    "SMTP_RELAY_HOST",
    "SMTP_RELAY_PORT",
    "SMTP_RELAY_TLS",
    "SMTP_RELAY_USER",
    "SMTP_RELAY_PASS",
    "SMTP_RELAY_FROM",
    // Config file location
    config_file::CONFIG_FILE_ENV,
];

#[derive(Debug, Clone)]
pub struct Config {
    pub mail_domain: String,
    pub smtp_hostname: String,
    pub smtp_bind: String,
    pub http_bind: String,
    pub data_dir: PathBuf,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub public_origin: String,
    pub allowed_hosts: Vec<String>,
    pub internal_auth_token: Option<String>,
    pub auth: AuthConfig,
    /// Effective `tracing` filter: `RUST_LOG`, else `server.log`, else `info`.
    pub log_level: String,
    /// Config file the values came from, if any.
    pub config_file: Option<PathBuf>,
    /// Permission advice for the config file, computed while it is read at
    /// startup so it never has to be reloaded.
    pub config_permissions_warning: Option<String>,

    // Retention & lock rules (seconds)
    pub unread_ttl_secs: i64,
    pub read_ttl_secs: i64,
    pub permanent_unread_ttl_secs: i64,
    pub permanent_read_ttl_secs: i64,
    pub lock_duration_secs: i64,
    pub max_lock_horizon_secs: i64,
    pub idle_unlocked_ttl_secs: i64,
    pub tombstone_ttl_secs: i64,

    // Limits & anti-DoS quotas
    pub max_message_bytes: usize,
    pub max_recipients: usize,
    pub max_total_bytes: u64,
    pub max_unclaimed_bytes: u64,
    pub max_unclaimed_messages: usize,
    pub max_messages_per_address: usize,
    pub max_bytes_per_address: u64,
    pub max_locks_per_user: usize,
    pub max_permanent_per_user: usize,
    pub max_conns_per_ip: usize,
    pub max_smtp_conns_global: usize,
    pub max_smtp_inflight_bytes: usize,
    pub max_msgs_per_ip_per_min: usize,
    pub max_msgs_per_ip_per_day: usize,
    pub max_bytes_per_ip_per_day: u64,
    pub max_http_render_inflight_bytes: usize,
    pub max_sse_per_user: usize,
    pub max_password_concurrency: usize,

    // Forwarding feature toggles, verification & outbound SMTP relay
    pub enable_email_forwarding: bool,
    pub enable_discord_forwarding: bool,
    pub verify_token_ttl_secs: i64,
    pub max_verify_emails_per_user_per_day: usize,
    pub max_forward_bytes: usize,
    pub max_forward_inflight_bytes: usize,
    pub max_relay_emails_per_user_per_day: usize,
    pub smtp_relay: Option<SmtpRelayConfig>,
}

impl Config {
    /// Load the configuration from the environment only.
    pub fn load_from_env() -> Result<Self, ConfigError> {
        Self::load_from(|key| env::var(key).ok())
    }

    /// Load the configuration from a configuration file plus environment
    /// overrides.
    ///
    /// Precedence, highest first: environment variable, config file value,
    /// built-in default. `get` is called once for every key in [`ENV_KEYS`],
    /// whether or not a file already supplies the same value.
    pub fn load_from<F>(get: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let values: BTreeMap<&'static str, String> = ENV_KEYS
            .iter()
            .filter_map(|key| get(key).map(|value| (*key, value)))
            .collect();
        let env = Env(&values);

        let path = config_file::discover(env.raw(config_file::CONFIG_FILE_ENV))?;
        let (file, config_permissions_warning) = match &path {
            Some(found) => {
                let file = config_file::load(found)?;
                let warning = config_file::secret_permissions_warning(found, &file);
                (file, warning)
            }
            None => (FileConfig::default(), None),
        };

        let mut config = Self::merge(&env, &file, path)?;
        config.config_permissions_warning = config_permissions_warning;
        config
            .validate()
            .map_err(|message| ConfigError::Invalid { message })?;
        Ok(config)
    }

    fn merge(
        env: &Env<'_>,
        file: &FileConfig,
        config_file_path: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let mail_domain = pick(
            env.string("MAIL_DOMAIN"),
            file.server.mail_domain.clone(),
            || "example.org".to_string(),
        )
        .to_ascii_lowercase();
        let smtp_hostname = pick(
            env.string("SMTP_HOSTNAME"),
            file.server.smtp_hostname.clone(),
            || format!("mx.{mail_domain}"),
        )
        .to_ascii_lowercase();
        let smtp_bind = pick(
            env.string("SMTP_BIND"),
            file.server.smtp_bind.clone(),
            || "0.0.0.0:25".to_string(),
        );
        let http_bind = pick(
            env.string("HTTP_BIND"),
            file.server.http_bind.clone(),
            || "127.0.0.1:18025".to_string(),
        );
        let data_dir = pick(
            env.string("DATA_DIR").map(PathBuf::from),
            file.server.data_dir.clone(),
            || PathBuf::from("./data"),
        );
        let public_origin = pick(
            env.string("PUBLIC_ORIGIN"),
            file.server.public_origin.clone(),
            || format!("https://inbox.{mail_domain}"),
        );
        let allowed_hosts = match env.raw("ALLOWED_HOSTS") {
            Some(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .collect(),
            None => file
                .server
                .allowed_hosts
                .clone()
                .unwrap_or_default()
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        };
        let log_level = pick(env.string("RUST_LOG"), file.server.log.clone(), || {
            "info".to_string()
        });

        // Blank variables are an explicit "off" for these optional settings, so
        // a file value can be cleared per deployment; an absent variable defers
        // to the file.
        let tls_cert_path = resolve_optional(
            env_optional(env, "TLS_CERT_PATH", |value| PathBuf::from(value)),
            file.tls
                .cert_path
                .clone()
                .filter(|path| !path.as_os_str().is_empty()),
        );
        let tls_key_path = resolve_optional(
            env_optional(env, "TLS_KEY_PATH", |value| PathBuf::from(value)),
            file.tls
                .key_path
                .clone()
                .filter(|path| !path.as_os_str().is_empty()),
        );
        let internal_auth_token = resolve_optional(
            env_optional(env, "INTERNAL_AUTH_TOKEN", str::to_string),
            file.security
                .internal_auth_token
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
        );

        let auth = AuthConfig::resolve(env, &file.auth)?;
        let enable_email_forwarding = pick(
            env.flag("ENABLE_EMAIL_FORWARDING")?,
            file.forwarding.email_enabled,
            || true,
        );
        let enable_discord_forwarding = pick(
            env.flag("ENABLE_DISCORD_FORWARDING")?,
            file.forwarding.discord_enabled,
            || true,
        );
        // No relay is configured when email forwarding is turned off, so a
        // stray relay block cannot re-enable it.
        let smtp_relay = if enable_email_forwarding {
            Self::relay(env, file.relay.as_ref(), &mail_domain)?
        } else {
            None
        };

        Ok(Self {
            mail_domain,
            smtp_hostname,
            smtp_bind,
            http_bind,
            data_dir,
            tls_cert_path,
            tls_key_path,
            public_origin,
            allowed_hosts,
            log_level,
            config_file: config_file_path,
            config_permissions_warning: None,
            internal_auth_token,
            auth,
            unread_ttl_secs: pick(
                env.i64("UNREAD_TTL_SECS")?,
                file_secs("retention.unread", file.retention.unread.as_ref())?,
                || 24 * 3600,
            ),
            read_ttl_secs: pick(
                env.i64("READ_TTL_SECS")?,
                file_secs("retention.read", file.retention.read.as_ref())?,
                || 4 * 3600,
            ),
            permanent_unread_ttl_secs: pick(
                env.i64("PERMANENT_UNREAD_TTL_SECS")?,
                file_secs(
                    "retention.permanent_unread",
                    file.retention.permanent_unread.as_ref(),
                )?,
                || 7 * 24 * 3600,
            ),
            permanent_read_ttl_secs: pick(
                env.i64("PERMANENT_READ_TTL_SECS")?,
                file_secs(
                    "retention.permanent_read",
                    file.retention.permanent_read.as_ref(),
                )?,
                || 24 * 3600,
            ),
            lock_duration_secs: pick(
                env.i64("LOCK_DURATION_SECS")?,
                file_secs(
                    "retention.lock_duration",
                    file.retention.lock_duration.as_ref(),
                )?,
                || 7 * 24 * 3600,
            ),
            max_lock_horizon_secs: pick(
                env.i64("MAX_LOCK_HORIZON_SECS")?,
                file_secs(
                    "retention.max_lock_horizon",
                    file.retention.max_lock_horizon.as_ref(),
                )?,
                || 7 * 24 * 3600,
            ),
            idle_unlocked_ttl_secs: pick(
                env.i64("IDLE_UNLOCKED_TTL_SECS")?,
                file_secs(
                    "retention.idle_unlocked",
                    file.retention.idle_unlocked.as_ref(),
                )?,
                || 24 * 3600,
            ),
            tombstone_ttl_secs: pick(
                env.i64("TOMBSTONE_TTL_SECS")?,
                file_secs("retention.tombstone", file.retention.tombstone.as_ref())?,
                || 90 * 24 * 3600,
            ),
            max_message_bytes: pick(
                env.usize("MAX_MESSAGE_BYTES")?,
                file_bytes_usize(
                    "limits.max_message_bytes",
                    file.limits.max_message_bytes.as_ref(),
                )?,
                || 15 * 1024 * 1024,
            ),
            max_recipients: pick(
                env.usize("MAX_RECIPIENTS")?,
                file.limits.max_recipients,
                || 20,
            ),
            max_total_bytes: pick(
                env.u64("MAX_TOTAL_BYTES")?,
                file_bytes(
                    "limits.max_total_bytes",
                    file.limits.max_total_bytes.as_ref(),
                )?,
                || 1024 * 1024 * 1024,
            ),
            max_unclaimed_bytes: pick(
                env.u64("MAX_UNCLAIMED_BYTES")?,
                file_bytes(
                    "limits.max_unclaimed_bytes",
                    file.limits.max_unclaimed_bytes.as_ref(),
                )?,
                || 256 * 1024 * 1024,
            ),
            max_unclaimed_messages: pick(
                env.usize("MAX_UNCLAIMED_MESSAGES")?,
                file.limits.max_unclaimed_messages,
                || 500,
            ),
            max_messages_per_address: pick(
                env.usize("MAX_MESSAGES_PER_ADDRESS")?,
                file.limits.max_messages_per_address,
                || 100,
            ),
            max_bytes_per_address: pick(
                env.u64("MAX_BYTES_PER_ADDRESS")?,
                file_bytes(
                    "limits.max_bytes_per_address",
                    file.limits.max_bytes_per_address.as_ref(),
                )?,
                || 64 * 1024 * 1024,
            ),
            max_locks_per_user: pick(
                env.usize("MAX_LOCKS_PER_USER")?,
                file.limits.max_locks_per_user,
                || 50,
            ),
            max_permanent_per_user: pick(
                env.usize("MAX_PERMANENT_PER_USER")?,
                file.limits.max_permanent_per_user,
                || 5,
            ),
            max_conns_per_ip: pick(
                env.usize("MAX_CONNS_PER_IP")?,
                file.limits.max_conns_per_ip,
                || 10,
            ),
            max_smtp_conns_global: pick(
                env.usize("MAX_SMTP_CONNS_GLOBAL")?,
                file.limits.max_smtp_conns_global,
                || 128,
            ),
            max_smtp_inflight_bytes: pick(
                env.usize("MAX_SMTP_INFLIGHT_BYTES")?,
                file_bytes_usize(
                    "limits.max_smtp_inflight_bytes",
                    file.limits.max_smtp_inflight_bytes.as_ref(),
                )?,
                || 64 * 1024 * 1024,
            ),
            max_msgs_per_ip_per_min: pick(
                env.usize("MAX_MSGS_PER_IP_PER_MIN")?,
                file.limits.max_msgs_per_ip_per_min,
                || 30,
            ),
            max_msgs_per_ip_per_day: pick(
                env.usize("MAX_MSGS_PER_IP_PER_DAY")?,
                file.limits.max_msgs_per_ip_per_day,
                || 1000,
            ),
            max_bytes_per_ip_per_day: pick(
                env.u64("MAX_BYTES_PER_IP_PER_DAY")?,
                file_bytes(
                    "limits.max_bytes_per_ip_per_day",
                    file.limits.max_bytes_per_ip_per_day.as_ref(),
                )?,
                || 256 * 1024 * 1024,
            ),
            max_http_render_inflight_bytes: pick(
                env.usize("MAX_HTTP_RENDER_INFLIGHT_BYTES")?,
                file_bytes_usize(
                    "limits.max_http_render_inflight_bytes",
                    file.limits.max_http_render_inflight_bytes.as_ref(),
                )?,
                || 64 * 1024 * 1024,
            ),
            max_sse_per_user: pick(
                env.usize("MAX_SSE_PER_USER")?,
                file.limits.max_sse_per_user,
                || 8,
            ),
            max_password_concurrency: pick(
                env.usize("MAX_PASSWORD_CONCURRENCY")?,
                file.limits.max_password_concurrency,
                || 4,
            ),
            max_forward_bytes: pick(
                env.usize("MAX_FORWARD_BYTES")?,
                file_bytes_usize(
                    "forwarding.max_forward_bytes",
                    file.forwarding.max_forward_bytes.as_ref(),
                )?,
                || 5 * 1024 * 1024,
            ),
            max_forward_inflight_bytes: pick(
                env.usize("MAX_FORWARD_INFLIGHT_BYTES")?,
                file_bytes_usize(
                    "forwarding.max_forward_inflight_bytes",
                    file.forwarding.max_forward_inflight_bytes.as_ref(),
                )?,
                || 64 * 1024 * 1024,
            ),
            enable_email_forwarding,
            enable_discord_forwarding,
            verify_token_ttl_secs: pick(
                env.i64("VERIFY_TOKEN_TTL_SECS")?,
                file_secs(
                    "forwarding.verify_token_ttl",
                    file.forwarding.verify_token_ttl.as_ref(),
                )?,
                || 24 * 3600,
            ),
            max_verify_emails_per_user_per_day: pick(
                env.usize("MAX_VERIFY_EMAILS_PER_DAY")?,
                file.forwarding.max_verify_emails_per_day,
                || 10,
            ),
            max_relay_emails_per_user_per_day: pick(
                env.usize("MAX_RELAY_EMAILS_PER_DAY")?,
                file.forwarding.max_relay_emails_per_day,
                || 100,
            ),
            smtp_relay,
        })
    }

    fn relay(
        env: &Env<'_>,
        file: Option<&config_file::RelaySection>,
        mail_domain: &str,
    ) -> Result<Option<SmtpRelayConfig>, ConfigError> {
        let Some(host) = resolve_optional(
            env_optional(env, "SMTP_RELAY_HOST", str::to_string),
            file.and_then(|relay| relay.host.as_deref())
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .map(str::to_string),
        ) else {
            return Ok(None);
        };
        let port = pick(
            env.u16("SMTP_RELAY_PORT")?,
            file.and_then(|relay| relay.port),
            || 587,
        );
        let username = pick(
            env.string("SMTP_RELAY_USER"),
            file.and_then(|relay| relay.username.clone()),
            String::new,
        );
        let password = pick(
            env.string("SMTP_RELAY_PASS"),
            file.and_then(|relay| relay.password.clone()),
            String::new,
        );
        let from = pick(
            env.non_empty("SMTP_RELAY_FROM"),
            file.and_then(|relay| relay.from.as_deref())
                .map(str::trim)
                .filter(|from| !from.is_empty())
                .map(str::to_string),
            || format!("forward@{mail_domain}"),
        );
        let tls_mode = pick(
            env.string("SMTP_RELAY_TLS")
                .map(|value| value.to_ascii_lowercase()),
            file.and_then(|relay| relay.tls.clone())
                .map(|value| value.to_ascii_lowercase()),
            || {
                if port == 465 {
                    "smtps".to_string()
                } else {
                    "starttls".to_string()
                }
            },
        );
        Ok(Some(SmtpRelayConfig {
            host,
            port,
            username,
            password,
            from,
            tls_mode,
        }))
    }

    pub fn default_relay_from(&self) -> String {
        self.smtp_relay
            .as_ref()
            .map(|r| r.from.clone())
            .unwrap_or_else(|| format!("forward@{}", self.mail_domain))
    }

    pub fn any_forwarding_enabled(&self) -> bool {
        self.enable_email_forwarding || self.enable_discord_forwarding
    }

    pub fn is_relay_active(&self) -> bool {
        self.enable_email_forwarding && self.smtp_relay.is_some()
    }

    pub fn permanent_slots_enabled(&self) -> bool {
        // Permanent slots are meaningless without per-user identities:
        // with AUTH_MODE=none everyone shares one anonymous identity.
        self.auth.mode == AuthMode::Header
    }

    pub fn relay_from_local_part_on_domain(&self) -> Option<String> {
        if !self.enable_email_forwarding {
            return None;
        }
        let relay = self.smtp_relay.as_ref()?;
        let (lp, dom) = relay.from.trim().rsplit_once('@')?;
        if dom.eq_ignore_ascii_case(&self.mail_domain) {
            Some(lp.to_ascii_lowercase())
        } else {
            None
        }
    }

    /// Extract the normalized host (without port) from a `Host` header value
    /// and check whether it is permitted (PUBLIC_ORIGIN host, loopback, or
    /// explicitly configured `ALLOWED_HOSTS`). Defends against DNS rebinding.
    pub fn is_allowed_http_host(&self, raw_host: &str) -> bool {
        let Some(host) = extract_host_without_port(raw_host) else {
            return false;
        };
        if matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
            return true;
        }
        if let Some(origin_host) = extract_origin_host(&self.public_origin)
            && host == origin_host
        {
            return true;
        }
        self.allowed_hosts
            .iter()
            .any(|allowed| extract_host_without_port(allowed).is_some_and(|norm| norm == host))
    }

    pub fn validate(&self) -> Result<(), String> {
        self.auth.validate()?;
        if self.auth.mode == AuthMode::None
            && !self.auth.allow_non_loopback
            && !is_loopback_bind(&self.http_bind)
        {
            return Err(format!(
                "AUTH_MODE=none refuses non-loopback HTTP_BIND '{}'; bind to 127.0.0.1/::1/localhost or set AUTH_NONE_ALLOW_NON_LOOPBACK=1",
                self.http_bind
            ));
        }
        if self.auth.mode == AuthMode::Header
            && self.internal_auth_token.is_none()
            && !self.auth.allow_header_without_internal_token
            && !is_loopback_bind(&self.http_bind)
        {
            return Err(format!(
                "AUTH_MODE=header refuses non-loopback HTTP_BIND '{}' without INTERNAL_AUTH_TOKEN; set INTERNAL_AUTH_TOKEN, bind to loopback, or set AUTH_HEADER_ALLOW_NO_INTERNAL_TOKEN=1",
                self.http_bind
            ));
        }
        for host in &self.allowed_hosts {
            if extract_host_without_port(host).is_none() {
                return Err(format!("invalid ALLOWED_HOSTS entry '{host}'"));
            }
        }
        if !is_valid_dns_name(&self.mail_domain) {
            return Err(format!("invalid MAIL_DOMAIN '{}'", self.mail_domain));
        }
        if !is_valid_dns_name(&self.smtp_hostname) {
            return Err(format!("invalid SMTP_HOSTNAME '{}'", self.smtp_hostname));
        }
        let origin = self.public_origin.trim();
        if (!origin.starts_with("https://") && !origin.starts_with("http://"))
            || origin.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(format!(
                "invalid PUBLIC_ORIGIN '{}': must start with https:// or http:// with no whitespace",
                self.public_origin
            ));
        }
        if self.verify_token_ttl_secs <= 0 {
            return Err("VERIFY_TOKEN_TTL_SECS must be positive".to_string());
        }
        if self.unread_ttl_secs <= 0 || self.read_ttl_secs <= 0 {
            return Err("UNREAD_TTL_SECS and READ_TTL_SECS must be positive".to_string());
        }
        if self.read_ttl_secs > self.unread_ttl_secs {
            return Err("READ_TTL_SECS cannot exceed UNREAD_TTL_SECS".to_string());
        }
        if self.permanent_unread_ttl_secs <= 0 || self.permanent_read_ttl_secs <= 0 {
            return Err(
                "PERMANENT_UNREAD_TTL_SECS and PERMANENT_READ_TTL_SECS must be positive"
                    .to_string(),
            );
        }
        if self.permanent_read_ttl_secs > self.permanent_unread_ttl_secs {
            return Err(
                "PERMANENT_READ_TTL_SECS cannot exceed PERMANENT_UNREAD_TTL_SECS".to_string(),
            );
        }
        if self.lock_duration_secs <= 0 || self.max_lock_horizon_secs <= 0 {
            return Err(
                "LOCK_DURATION_SECS and MAX_LOCK_HORIZON_SECS must be positive".to_string(),
            );
        }
        if self.lock_duration_secs > self.max_lock_horizon_secs {
            return Err("LOCK_DURATION_SECS cannot exceed MAX_LOCK_HORIZON_SECS".to_string());
        }
        if self.idle_unlocked_ttl_secs < 0 {
            return Err("IDLE_UNLOCKED_TTL_SECS cannot be negative".to_string());
        }
        if self.tombstone_ttl_secs < 0 {
            return Err("TOMBSTONE_TTL_SECS cannot be negative".to_string());
        }
        if self.max_message_bytes < 1024 || self.max_message_bytes > 50 * 1024 * 1024 {
            return Err("MAX_MESSAGE_BYTES must be between 1 KiB and 50 MiB".to_string());
        }
        if self.max_recipients == 0 || self.max_recipients > 100 {
            return Err("MAX_RECIPIENTS must be between 1 and 100".to_string());
        }
        if self.max_total_bytes == 0 {
            return Err("MAX_TOTAL_BYTES must be >= 1".to_string());
        }
        if self.max_unclaimed_messages == 0 || self.max_unclaimed_bytes == 0 {
            return Err("MAX_UNCLAIMED_MESSAGES and MAX_UNCLAIMED_BYTES must be >= 1".to_string());
        }
        if self.max_messages_per_address == 0
            || self.max_bytes_per_address < self.max_message_bytes as u64
        {
            return Err("per-address caps must allow at least one max-size message".to_string());
        }
        if self.max_locks_per_user == 0 {
            return Err("MAX_LOCKS_PER_USER must be >= 1".to_string());
        }
        if self.max_permanent_per_user == 0 {
            return Err("MAX_PERMANENT_PER_USER must be >= 1".to_string());
        }
        if self.max_conns_per_ip == 0 {
            return Err("MAX_CONNS_PER_IP must be >= 1".to_string());
        }
        if self.max_msgs_per_ip_per_min == 0 {
            return Err("MAX_MSGS_PER_IP_PER_MIN must be >= 1".to_string());
        }
        if self.max_msgs_per_ip_per_day == 0 {
            return Err("MAX_MSGS_PER_IP_PER_DAY must be >= 1".to_string());
        }
        if self.max_bytes_per_ip_per_day < self.max_message_bytes as u64 {
            return Err("MAX_BYTES_PER_IP_PER_DAY must be >= MAX_MESSAGE_BYTES".to_string());
        }
        if self.max_http_render_inflight_bytes < self.max_message_bytes {
            return Err("MAX_HTTP_RENDER_INFLIGHT_BYTES must be >= MAX_MESSAGE_BYTES".to_string());
        }
        if self.max_sse_per_user == 0 {
            return Err("MAX_SSE_PER_USER must be >= 1".to_string());
        }
        if !(1..=16).contains(&self.max_password_concurrency) {
            return Err("MAX_PASSWORD_CONCURRENCY must be between 1 and 16".to_string());
        }
        if self.max_smtp_conns_global == 0 {
            return Err("MAX_SMTP_CONNS_GLOBAL must be >= 1".to_string());
        }
        if self.max_smtp_inflight_bytes < self.max_message_bytes {
            return Err("MAX_SMTP_INFLIGHT_BYTES must be >= MAX_MESSAGE_BYTES".to_string());
        }
        if self.max_forward_bytes < 1024 || self.max_forward_inflight_bytes < self.max_forward_bytes
        {
            return Err("invalid forwarding byte limits".to_string());
        }
        if self.enable_email_forwarding
            && let Some(relay) = &self.smtp_relay
        {
            if !is_valid_dns_name(&relay.host.to_ascii_lowercase()) {
                return Err(format!("invalid SMTP_RELAY_HOST '{}'", relay.host));
            }
            #[cfg(not(test))]
            let tls_ok = matches!(relay.tls_mode.as_str(), "starttls" | "smtps");
            #[cfg(test)]
            let tls_ok = matches!(relay.tls_mode.as_str(), "starttls" | "smtps" | "none");
            if !tls_ok {
                return Err("SMTP_RELAY_TLS must be 'starttls' or 'smtps'".to_string());
            }
            if !relay.from.contains('@') {
                return Err("SMTP_RELAY_FROM must be a valid email address".to_string());
            }
        }
        Ok(())
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.data_dir.join("blobs")
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("inbox.db")
    }
}

fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_loopback_bind(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    let host = if let Some(rest) = bind.strip_prefix('[') {
        rest.split_once("]:").map(|(h, _)| h)
    } else {
        bind.rsplit_once(':').map(|(h, _)| h)
    };
    let Some(host) = host else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Environment values, keyed by the names in [`ENV_KEYS`].
struct Env<'a>(&'a BTreeMap<&'static str, String>);

impl<'a> Env<'a> {
    fn raw(&self, key: &str) -> Option<&'a str> {
        self.0.get(key).map(String::as_str)
    }

    /// Value as-is, matching the historical behaviour of `env_str`.
    fn string(&self, key: &str) -> Option<String> {
        self.raw(key).map(str::to_string)
    }

    fn trimmed(&self, key: &str) -> Option<String> {
        self.raw(key).map(|value| value.trim().to_string())
    }

    /// Trimmed value, or `None` when it is absent or blank.
    fn non_empty(&self, key: &str) -> Option<String> {
        self.trimmed(key).filter(|value| !value.is_empty())
    }

    /// Strict integer parsing: an unset or blank variable defers to the file/default,
    /// while a non-empty unparseable value (e.g. `15MiB` or `24h` in a numeric env var)
    /// fails startup loudly instead of silently falling back.
    fn parse_int<T: std::str::FromStr>(&self, key: &str) -> Result<Option<T>, ConfigError> {
        let Some(raw) = self.raw(key) else {
            return Ok(None);
        };
        let value = raw.trim();
        if value.is_empty() {
            return Ok(None);
        }
        value
            .parse::<T>()
            .map(Some)
            .map_err(|_| ConfigError::Invalid {
                message: format!(
                    "invalid {key} '{value}': expected an integer (use the TOML config file for unit suffixes like 24h or 15MiB)"
                ),
            })
    }

    fn i64(&self, key: &str) -> Result<Option<i64>, ConfigError> {
        self.parse_int(key)
    }

    fn u64(&self, key: &str) -> Result<Option<u64>, ConfigError> {
        self.parse_int(key)
    }

    fn u16(&self, key: &str) -> Result<Option<u16>, ConfigError> {
        self.parse_int(key)
    }

    fn usize(&self, key: &str) -> Result<Option<usize>, ConfigError> {
        self.parse_int(key)
    }

    /// Strict flag: like main's `env_bool_default`, an unrecognised value is
    /// an error rather than a silent false.
    fn flag(&self, key: &str) -> Result<Option<bool>, ConfigError> {
        let Some(raw) = self.raw(key) else {
            return Ok(None);
        };
        let value = raw.trim();
        if value.is_empty() {
            return Ok(None);
        }
        match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            other => Err(ConfigError::Invalid {
                message: format!(
                    "invalid {key} '{other}': expected true/false (or 1/0, yes/no, on/off)"
                ),
            }),
        }
    }
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let rest = origin
        .trim()
        .strip_prefix("https://")
        .or_else(|| origin.trim().strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    extract_host_without_port(authority)
}

pub(crate) fn extract_host_without_port(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let addr = &rest[..end];
        if addr.is_empty() || addr.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let trailing = &rest[end + 1..];
        if !trailing.is_empty() {
            let port_str = trailing.strip_prefix(':')?;
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(format!("[{}]", addr.to_ascii_lowercase()));
    }

    let host = match trimmed.rsplit_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return None;
            }
            h
        }
        None => trimmed,
    };
    if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Environment value if present, else the file value, else the default.
fn pick<T>(env: Option<T>, file: Option<T>, default: impl FnOnce() -> T) -> T {
    env.or(file).unwrap_or_else(default)
}

/// `Some(None)` when the variable is present but blank, meaning an explicit
/// "unset this"; `None` when it is absent, meaning "defer to the file".
fn env_optional<T>(env: &Env<'_>, key: &str, convert: impl FnOnce(&str) -> T) -> Option<Option<T>> {
    env.raw(key).map(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(convert(trimmed))
        }
    })
}

fn resolve_optional<T>(env: Option<Option<T>>, file: Option<T>) -> Option<T> {
    match env {
        Some(explicit) => explicit,
        None => file,
    }
}

fn auth_mode(env: &Env<'_>, file_mode: Option<&str>) -> Result<AuthMode, ConfigError> {
    if let Some(raw) = env.raw("AUTH_MODE") {
        let value = raw.trim();
        if !value.is_empty() {
            return AuthMode::parse(value).ok_or_else(|| ConfigError::Invalid {
                message: format!("invalid AUTH_MODE '{value}': expected 'header' or 'none'"),
            });
        }
    }
    if let Some(raw) = file_mode {
        let value = raw.trim();
        if !value.is_empty() {
            return AuthMode::parse(value).ok_or_else(|| ConfigError::Invalid {
                message: format!("invalid auth.mode '{value}': expected 'header' or 'none'"),
            });
        }
    }
    Ok(AuthMode::Header)
}

fn file_secs(key: &str, value: Option<&TimeSpan>) -> Result<Option<i64>, ConfigError> {
    match value {
        None => Ok(None),
        Some(span) => span
            .secs()
            .map(Some)
            .map_err(|message| ConfigError::Invalid {
                message: format!("{key}: {message}"),
            }),
    }
}

fn file_bytes(key: &str, value: Option<&ByteSize>) -> Result<Option<u64>, ConfigError> {
    match value {
        None => Ok(None),
        Some(size) => size
            .bytes()
            .map(Some)
            .map_err(|message| ConfigError::Invalid {
                message: format!("{key}: {message}"),
            }),
    }
}

fn file_bytes_usize(key: &str, value: Option<&ByteSize>) -> Result<Option<usize>, ConfigError> {
    match file_bytes(key, value)? {
        None => Ok(None),
        Some(bytes) => usize::try_from(bytes)
            .map(Some)
            .map_err(|_| ConfigError::Invalid {
                message: format!("{key}: {bytes} bytes does not fit in memory"),
            }),
    }
}
