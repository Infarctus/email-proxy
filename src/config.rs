use std::env;
use std::path::PathBuf;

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
        }
    }
}

impl AuthConfig {
    fn from_env() -> Self {
        let mut auth = Self::default();
        if let Ok(mode) = env::var("AUTH_MODE")
            && !mode.trim().is_empty()
        {
            match AuthMode::parse(&mode) {
                Some(m) => auth.mode = m,
                None => panic!(
                    "invalid AUTH_MODE '{}': expected 'header' or 'none'",
                    mode.trim()
                ),
            }
        }
        if let Ok(h) = env::var("AUTH_USER_HEADER") {
            auth.user_header = h.trim().to_string();
        }
        if let Ok(h) = env::var("AUTH_NAME_HEADER") {
            auth.name_header = h.trim().to_string();
        }
        if let Ok(h) = env::var("INTERNAL_AUTH_HEADER") {
            auth.internal_header = h.trim().to_string();
        }
        if let Ok(id) = env::var("AUTH_ANONYMOUS_USER_ID") {
            auth.anonymous_user_id = id.trim().to_string();
        }
        if let Ok(name) = env::var("AUTH_ANONYMOUS_USER_NAME") {
            auth.anonymous_user_name = name.trim().to_string();
        }
        auth.allow_non_loopback = env_bool("AUTH_NONE_ALLOW_NON_LOOPBACK");
        auth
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
    pub internal_auth_token: Option<String>,
    pub auth: AuthConfig,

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
    pub fn from_env() -> Self {
        let mail_domain = env_str("MAIL_DOMAIN", "example.org").to_ascii_lowercase();
        let smtp_hostname =
            env_str("SMTP_HOSTNAME", &format!("mx.{mail_domain}")).to_ascii_lowercase();
        let smtp_bind = env_str("SMTP_BIND", "0.0.0.0:25");
        let http_bind = env_str("HTTP_BIND", "127.0.0.1:18025");
        let data_dir = PathBuf::from(env_str("DATA_DIR", "./data"));
        let public_origin = env_str("PUBLIC_ORIGIN", &format!("https://inbox.{mail_domain}"));

        let tls_cert_path = env::var("TLS_CERT_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);
        let tls_key_path = env::var("TLS_KEY_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);
        let internal_auth_token = env::var("INTERNAL_AUTH_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let enable_email_forwarding = env_bool_default("ENABLE_EMAIL_FORWARDING", true);
        let enable_discord_forwarding = env_bool_default("ENABLE_DISCORD_FORWARDING", true);
        let smtp_relay = if enable_email_forwarding {
            Self::relay_from_env(&mail_domain)
        } else {
            None
        };
        let auth = AuthConfig::from_env();

        let cfg = Self {
            mail_domain,
            smtp_hostname,
            smtp_bind,
            http_bind,
            data_dir,
            tls_cert_path,
            tls_key_path,
            public_origin,
            internal_auth_token,
            auth,
            unread_ttl_secs: env_i64("UNREAD_TTL_SECS", 24 * 3600),
            read_ttl_secs: env_i64("READ_TTL_SECS", 4 * 3600),
            permanent_unread_ttl_secs: env_i64("PERMANENT_UNREAD_TTL_SECS", 7 * 24 * 3600),
            permanent_read_ttl_secs: env_i64("PERMANENT_READ_TTL_SECS", 24 * 3600),
            lock_duration_secs: env_i64("LOCK_DURATION_SECS", 7 * 24 * 3600),
            max_lock_horizon_secs: env_i64("MAX_LOCK_HORIZON_SECS", 7 * 24 * 3600),
            idle_unlocked_ttl_secs: env_i64("IDLE_UNLOCKED_TTL_SECS", 24 * 3600),
            tombstone_ttl_secs: env_i64("TOMBSTONE_TTL_SECS", 90 * 24 * 3600),
            max_message_bytes: env_usize("MAX_MESSAGE_BYTES", 15 * 1024 * 1024),
            max_recipients: env_usize("MAX_RECIPIENTS", 20),
            max_total_bytes: env_u64("MAX_TOTAL_BYTES", 1024 * 1024 * 1024),
            max_unclaimed_bytes: env_u64("MAX_UNCLAIMED_BYTES", 256 * 1024 * 1024),
            max_unclaimed_messages: env_usize("MAX_UNCLAIMED_MESSAGES", 500),
            max_messages_per_address: env_usize("MAX_MESSAGES_PER_ADDRESS", 100),
            max_bytes_per_address: env_u64("MAX_BYTES_PER_ADDRESS", 64 * 1024 * 1024),
            max_locks_per_user: env_usize("MAX_LOCKS_PER_USER", 50),
            max_permanent_per_user: env_usize("MAX_PERMANENT_PER_USER", 5),
            max_conns_per_ip: env_usize("MAX_CONNS_PER_IP", 10),
            max_smtp_conns_global: env_usize("MAX_SMTP_CONNS_GLOBAL", 64),
            max_smtp_inflight_bytes: env_usize("MAX_SMTP_INFLIGHT_BYTES", 64 * 1024 * 1024),
            max_msgs_per_ip_per_min: env_usize("MAX_MSGS_PER_IP_PER_MIN", 30),
            max_sse_per_user: env_usize("MAX_SSE_PER_USER", 8),
            max_password_concurrency: env_usize("MAX_PASSWORD_CONCURRENCY", 4),
            enable_email_forwarding,
            enable_discord_forwarding,
            verify_token_ttl_secs: env_i64("VERIFY_TOKEN_TTL_SECS", 24 * 3600),
            max_verify_emails_per_user_per_day: env_usize("MAX_VERIFY_EMAILS_PER_DAY", 10),
            max_forward_bytes: env_usize("MAX_FORWARD_BYTES", 5 * 1024 * 1024),
            max_forward_inflight_bytes: env_usize("MAX_FORWARD_INFLIGHT_BYTES", 64 * 1024 * 1024),
            max_relay_emails_per_user_per_day: env_usize("MAX_RELAY_EMAILS_PER_DAY", 100),
            smtp_relay,
        };
        cfg.validate().expect("invalid configuration");
        cfg
    }

    fn relay_from_env(mail_domain: &str) -> Option<SmtpRelayConfig> {
        let host = env::var("SMTP_RELAY_HOST")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let port = env::var("SMTP_RELAY_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(587);
        let username = env_str("SMTP_RELAY_USER", "");
        let password = env_str("SMTP_RELAY_PASS", "");
        let from = env::var("SMTP_RELAY_FROM")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("forward@{mail_domain}"));
        let tls_mode = env_str(
            "SMTP_RELAY_TLS",
            if port == 465 { "smtps" } else { "starttls" },
        )
        .to_ascii_lowercase();
        Some(SmtpRelayConfig {
            host,
            port,
            username,
            password,
            from,
            tls_mode,
        })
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
        if self.tombstone_ttl_secs < 0 {
            return Err("TOMBSTONE_TTL_SECS cannot be negative".to_string());
        }
        if self.max_message_bytes < 1024 || self.max_message_bytes > 50 * 1024 * 1024 {
            return Err("MAX_MESSAGE_BYTES must be between 1 KiB and 50 MiB".to_string());
        }
        if self.max_recipients == 0 || self.max_recipients > 100 {
            return Err("MAX_RECIPIENTS must be between 1 and 100".to_string());
        }
        if self.max_messages_per_address == 0
            || self.max_bytes_per_address < self.max_message_bytes as u64
        {
            return Err("per-address caps must allow at least one max-size message".to_string());
        }
        if self.max_permanent_per_user == 0 {
            return Err("MAX_PERMANENT_PER_USER must be >= 1".to_string());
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

fn env_str(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_i64(key: &str, default: i64) -> i64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(key: &str, default: u64) -> u64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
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

fn env_bool(key: &str) -> bool {
    env::var(key)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn env_usize(key: &str, default: usize) -> usize {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_bool_default(key: &str, default: bool) -> bool {
    match env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            other => {
                panic!("invalid {key} '{other}': expected true/false (or 1/0, yes/no, on/off)")
            }
        },
        _ => default,
    }
}
