//! TOML configuration file support.
//!
//! The file is the primary configuration source; environment variables still
//! override every key (see [`crate::config::Config::load_from`]). Every section
//! and key is optional, so an empty file behaves exactly like no file at all,
//! and unknown keys are rejected instead of silently ignored.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Environment variable naming an explicit configuration file.
pub const CONFIG_FILE_ENV: &str = "CONFIG_FILE";

/// Locations probed in order when `CONFIG_FILE` is unset.
pub const DEFAULT_PATHS: &[&str] = &["/etc/email-proxy/config.toml", "email-proxy.toml"];

/// Failure while reading, parsing or validating the configuration.
#[derive(Debug)]
pub enum ConfigError {
    /// `CONFIG_FILE` points at a path that does not exist.
    MissingFile { path: PathBuf },
    /// `CONFIG_FILE` points at something that is not a regular file.
    NotAFile { path: PathBuf },
    /// The file exists but could not be read.
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The file is not valid TOML or does not match the schema.
    Parse { path: PathBuf, message: String },
    /// Values are syntactically fine but semantically invalid.
    Invalid { message: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFile { path } => write!(
                f,
                "{} points at '{}', which does not exist",
                CONFIG_FILE_ENV,
                path.display()
            ),
            Self::NotAFile { path } => write!(
                f,
                "{} points at '{}', which is not a regular file",
                CONFIG_FILE_ENV,
                path.display()
            ),
            Self::Read { path, source } => {
                write!(f, "cannot read config file '{}': {source}", path.display())
            }
            Self::Parse { path, message } => {
                write!(f, "invalid config file '{}': {message}", path.display())
            }
            Self::Invalid { message } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Parsed configuration file. All sections and keys are optional.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub server: ServerSection,
    pub tls: TlsSection,
    pub auth: AuthSection,
    pub security: SecuritySection,
    pub retention: RetentionSection,
    pub limits: LimitsSection,
    pub forwarding: ForwardingSection,
    pub relay: Option<RelaySection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    pub mail_domain: Option<String>,
    pub smtp_hostname: Option<String>,
    pub smtp_bind: Option<String>,
    pub http_bind: Option<String>,
    /// Kept relative to the working directory, like `DATA_DIR`.
    pub data_dir: Option<PathBuf>,
    pub public_origin: Option<String>,
    /// Additional HTTP `Host` values allowed beyond `public_origin` and loopback.
    pub allowed_hosts: Option<Vec<String>>,
    /// `tracing` filter, equivalent to `RUST_LOG`.
    pub log: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsSection {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthSection {
    pub mode: Option<String>,
    pub user_header: Option<String>,
    pub name_header: Option<String>,
    pub internal_header: Option<String>,
    pub anonymous_user_id: Option<String>,
    pub anonymous_user_name: Option<String>,
    pub allow_none_non_loopback: Option<bool>,
    pub allow_header_without_internal_token: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySection {
    pub internal_auth_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionSection {
    pub unread: Option<TimeSpan>,
    pub read: Option<TimeSpan>,
    pub permanent_unread: Option<TimeSpan>,
    pub permanent_read: Option<TimeSpan>,
    pub lock_duration: Option<TimeSpan>,
    pub max_lock_horizon: Option<TimeSpan>,
    pub idle_unlocked: Option<TimeSpan>,
    pub tombstone: Option<TimeSpan>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    pub max_message_bytes: Option<ByteSize>,
    pub max_recipients: Option<usize>,
    pub max_total_bytes: Option<ByteSize>,
    pub max_unclaimed_bytes: Option<ByteSize>,
    pub max_unclaimed_messages: Option<usize>,
    pub max_messages_per_address: Option<usize>,
    pub max_bytes_per_address: Option<ByteSize>,
    pub max_locks_per_user: Option<usize>,
    pub max_permanent_per_user: Option<usize>,
    pub max_conns_per_ip: Option<usize>,
    pub max_smtp_conns_global: Option<usize>,
    pub max_smtp_inflight_bytes: Option<ByteSize>,
    pub max_msgs_per_ip_per_min: Option<usize>,
    pub max_msgs_per_ip_per_day: Option<usize>,
    pub max_bytes_per_ip_per_day: Option<ByteSize>,
    pub max_http_render_inflight_bytes: Option<ByteSize>,
    pub max_sse_per_user: Option<usize>,
    pub max_password_concurrency: Option<usize>,
}

/// Forwarding features, their verification mail and their quotas.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardingSection {
    pub email_enabled: Option<bool>,
    pub discord_enabled: Option<bool>,
    pub verify_token_ttl: Option<TimeSpan>,
    pub max_verify_emails_per_day: Option<usize>,
    pub max_forward_bytes: Option<ByteSize>,
    pub max_forward_inflight_bytes: Option<ByteSize>,
    pub max_relay_emails_per_day: Option<usize>,
}

/// Outbound SMTP relay. The whole block is inactive unless `host` is set.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelaySection {
    pub host: Option<String>,
    pub port: Option<u16>,
    /// `starttls` or `smtps`; defaults to `smtps` on port 465, else `starttls`.
    pub tls: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Envelope sender; defaults to `forward@<mail_domain>`.
    pub from: Option<String>,
}

/// A duration given either as an integer number of seconds or as a string such
/// as `"30m"`, `"24h"` or `"90d"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeSpan {
    Seconds(i64),
    Text(String),
}

impl TimeSpan {
    pub fn secs(&self) -> Result<i64, String> {
        match self {
            Self::Seconds(value) => Ok(*value),
            Self::Text(text) => parse_duration_text(text),
        }
    }
}

/// Hand-written so that a wrong type reports the field and the accepted forms
/// instead of serde's "did not match any variant of untagged enum".
impl<'de> Deserialize<'de> for TimeSpan {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SpanVisitor;

        impl serde::de::Visitor<'_> for SpanVisitor {
            type Value = TimeSpan;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "seconds as an integer, or a string with a unit such as \"30m\", \"24h\", \"90d\"",
                )
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(TimeSpan::Seconds(value))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                i64::try_from(value)
                    .map(TimeSpan::Seconds)
                    .map_err(|_| E::custom("duration is too large"))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(TimeSpan::Text(value.to_string()))
            }
        }

        deserializer.deserialize_any(SpanVisitor)
    }
}

/// A size given either as an integer number of bytes or as a string such as
/// `"512KiB"`, `"15MiB"` or `"1GiB"` (binary multiples).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteSize {
    Bytes(u64),
    Text(String),
}

impl ByteSize {
    pub fn bytes(&self) -> Result<u64, String> {
        match self {
            Self::Bytes(value) => Ok(*value),
            Self::Text(text) => parse_size_text(text),
        }
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SizeVisitor;

        impl serde::de::Visitor<'_> for SizeVisitor {
            type Value = ByteSize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "bytes as an integer, or a string with a unit such as \"512KiB\", \"15MiB\", \"1GiB\"",
                )
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                u64::try_from(value)
                    .map(ByteSize::Bytes)
                    .map_err(|_| E::custom("size cannot be negative"))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ByteSize::Bytes(value))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ByteSize::Text(value.to_string()))
            }
        }

        deserializer.deserialize_any(SizeVisitor)
    }
}

fn parse_duration_text(input: &str) -> Result<i64, String> {
    let text = input.trim();
    if let Ok(seconds) = text.parse::<i64>() {
        return Ok(seconds);
    }
    let (number, unit) = split_numeric_prefix(text);
    let value: i64 = number.parse().map_err(|_| {
        format!("invalid duration '{input}': use seconds (3600) or a unit such as 30m, 24h, 90d")
    })?;
    let multiplier = match unit.to_ascii_lowercase().as_str() {
        "" | "s" | "sec" | "secs" => 1,
        "m" | "min" | "mins" => 60,
        "h" | "hr" | "hrs" => 3600,
        "d" | "day" | "days" => 86_400,
        other => {
            return Err(format!(
                "invalid duration unit '{other}' in '{input}': use s, m, h or d"
            ));
        }
    };
    value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration '{input}' is too large"))
}

fn parse_size_text(input: &str) -> Result<u64, String> {
    let text = input.trim();
    if let Ok(bytes) = text.parse::<u64>() {
        return Ok(bytes);
    }
    let (number, unit) = split_numeric_prefix(text);
    let value: u64 = number.parse().map_err(|_| {
        format!(
            "invalid size '{input}': use bytes (15728640) or a unit such as 512KiB, 15MiB, 1GiB"
        )
    })?;
    let multiplier: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kib" | "kb" | "k" => 1024,
        "mib" | "mb" | "m" => 1024 * 1024,
        "gib" | "gb" | "g" => 1024 * 1024 * 1024,
        other => {
            return Err(format!(
                "invalid size unit '{other}' in '{input}': use B, KiB, MiB or GiB"
            ));
        }
    };
    value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size '{input}' is too large"))
}

fn split_numeric_prefix(text: &str) -> (&str, &str) {
    let boundary = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    text.split_at(boundary)
}

/// Resolve which file to read.
///
/// An explicit `CONFIG_FILE` must exist: a typo or a broken mount is reported
/// instead of silently running on defaults. An unset `CONFIG_FILE` probes the
/// default locations, where a missing file is not an error. Probe failures
/// other than "not found" (a permission problem, a path component that is a
/// file) are reported too: quietly booting on defaults would hide a
/// misconfigured deployment.
///
/// `CONFIG_FILE` set to an empty or blank value means "no file at all", which
/// disables the probe below — the same "blank means off" rule the optional
/// environment overrides follow.
pub fn discover(explicit: Option<&str>) -> Result<Option<PathBuf>, ConfigError> {
    if let Some(configured) = explicit {
        if configured.trim().is_empty() {
            return Ok(None);
        }
        let path = PathBuf::from(configured.trim());
        return match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => Ok(Some(path)),
            Ok(_) => Err(ConfigError::NotAFile { path }),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                Err(ConfigError::MissingFile { path })
            }
            Err(source) => Err(ConfigError::Read { path, source }),
        };
    }
    for candidate in DEFAULT_PATHS {
        let path = PathBuf::from(candidate);
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => return Ok(Some(path)),
            // A directory is not a configuration file; keep looking.
            Ok(_) => continue,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(ConfigError::Read { path, source }),
        }
    }
    Ok(None)
}

pub fn load(path: &Path) -> Result<FileConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str(&text).map_err(|error| ConfigError::Parse {
        path: path.to_path_buf(),
        message: describe(&error, &text),
    })
}

/// Render a TOML error as `line L, column C: message`.
///
/// Deliberately not `Display` on the error: that quotes the offending source
/// line, which would echo a secret to stderr and the journal when a
/// `internal_auth_token` or relay password line fails to parse.
fn describe(error: &toml::de::Error, text: &str) -> String {
    let Some(span) = error.span() else {
        return error.message().to_string();
    };
    let offset = span.start.min(text.len());
    let prefix = text.get(..offset).unwrap_or_default();
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = offset - prefix.rfind('\n').map_or(0, |index| index + 1) + 1;
    format!("line {line}, column {column}: {}", error.message())
}

/// True when the file carries a credential that should not be group- or
/// world-readable.
pub fn holds_secret(config: &FileConfig) -> bool {
    config
        .security
        .internal_auth_token
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
        || config
            .relay
            .as_ref()
            .and_then(|relay| relay.password.as_deref())
            .is_some_and(|value| !value.trim().is_empty())
}

/// Warn when the file itself carries a credential but is group-writable or
/// readable outside its group.
#[cfg(unix)]
pub fn secret_permissions_warning(path: &Path, config: &FileConfig) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    if !holds_secret(config) {
        return None;
    }
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    // Group read is legitimate (`root:email-proxy 0640`); group write,
    // world read and anything wider are not.
    if mode & 0o027 == 0 {
        return None;
    }
    Some(format!(
        "config file '{}' contains a secret but is writable by group or readable by others (mode {:04o}); consider `chmod 600` or `chown root:email-proxy` with 0640",
        path.display(),
        mode & 0o777
    ))
}

#[cfg(not(unix))]
pub fn secret_permissions_warning(_path: &Path, _config: &FileConfig) -> Option<String> {
    None
}
