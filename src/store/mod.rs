use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use rand::{Rng, RngCore};
use ring::digest;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use uuid::Uuid;

use crate::config::Config;
use crate::mime::{self, AttachmentData, AttachmentMeta, ParsedSummary};

// One-shot query_row row shapes; element order matches the SELECT column order.
type ForwardPlanRow = (
    Option<String>, // owner_id
    i64,            // is_permanent
    i64,            // forward_email_enabled
    i64,            // forward_webhook_enabled
    i64,            // forward_keep_copy
    Option<String>, // forward_email_override
    Option<String>, // forward_webhook_override
    Option<String>, // lock_password_hash (AUTH_MODE=none password locks)
);
type ForwardSettingsRow = (
    i64,            // address id
    Option<String>, // owner_id
    i64,            // forward_email_enabled
    i64,            // forward_webhook_enabled
    i64,            // forward_keep_copy
    Option<String>, // forward_email_override
    Option<String>, // forward_webhook_override
    Option<String>, // lock_password_hash (AUTH_MODE=none password locks)
);
type LockStateRow = (
    i64,            // address id
    Option<String>, // owner_id
    Option<i64>,    // locked_until
    i64,            // is_permanent
    Option<String>, // lock_password_hash (AUTH_MODE=none password locks)
);
type AttachmentAccessRow = (
    String,         // address local_part
    Option<String>, // address owner_id
    Option<i64>,    // address locked_until
    i64,            // address is_permanent
    Option<String>, // address lock_password_hash (AUTH_MODE=none password locks)
);
type InboxAddressRow = (
    i64,            // id
    Option<String>, // owner_id
    Option<String>, // owner_name
    i64,            // created_at
    Option<i64>,    // locked_until
    i64,            // extensions
    i64,            // is_permanent
    i64,            // forward_email_enabled
    i64,            // forward_webhook_enabled
    i64,            // forward_keep_copy
    Option<String>, // forward_email_override
    Option<String>, // forward_webhook_override
    Option<i64>,    // last_forward_at
    Option<String>, // last_forward_error
    Option<String>, // lock_password_hash (AUTH_MODE=none password locks)
);
type MessageMetaRow = (
    String,         // address local_part
    Option<String>, // address owner_id
    Option<i64>,    // address locked_until
    i64,            // address is_permanent
    String,         // envelope_from
    String,         // envelope_to
    i64,            // size_bytes
    i64,            // received_at
    i64,            // unread_ttl_secs
    Option<String>, // address lock_password_hash (AUTH_MODE=none password locks)
);
type MessageOwnerRow = (
    String,         // address local_part
    Option<String>, // address owner_id
    Option<i64>,    // address locked_until
    i64,            // address is_permanent
    i64,            // unread_ttl_secs
    Option<String>, // address lock_password_hash (AUTH_MODE=none password locks)
);

const SCHEMA_VERSION: i64 = 7;
const VERIFY_RESEND_COOLDOWN_SECS: i64 = 60;
const VERIFY_TOKEN_BYTES: usize = 32;
pub const VERIFY_TOKEN_STR_LEN: usize = 43;
const RESERVED_LOCAL_PARTS: &[&str] = &[
    "postmaster",
    "abuse",
    "mailer-daemon",
    "forward",
    "forwarder",
    "noreply",
    "no-reply",
    "bounce",
    "bounces",
    // CA/B Forum BR §3.2.2.4.4 constructed DCV addresses & well-known role accounts.
    "admin",
    "administrator",
    "hostmaster",
    "webmaster",
    "root",
    "security",
    "ssladmin",
    "ssladministrator",
    "sslwebmaster",
    "sysadmin",
    "info",
    "support",
    "noc",
    "dns",
];
const SHORT_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

#[derive(Debug)]
pub enum StoreError {
    InvalidLocalPart(String),
    InvalidTarget(String),
    ReservedLocalPart(String),
    Tombstoned,
    LockedByOther,
    OwnerRequired,
    NotFound,
    LockLimitReached,
    PermanentLimitReached,
    PermanentDisabled,
    PasswordRequired,
    WrongPassword,
    PasswordRateLimited(i64),
    EmailNotVerified,
    VerifyCooldown(i64),
    VerifyLimitReached,
    Internal(String),
    StorageFull,
    Io(std::io::Error),
    Db(rusqlite::Error),
}

const MIN_LOCK_PASSWORD_CHARS: usize = 10;
const MAX_LOCK_PASSWORD_CHARS: usize = 128;
const PASSWORD_THROTTLE_THRESHOLD: u32 = 5;
const PASSWORD_THROTTLE_MAX_SECS: i64 = 300;
const PASSWORD_THROTTLE_RESET_SECS: i64 = 900;

#[derive(Debug, Clone, Copy)]
struct PasswordThrottleState {
    failures: u32,
    locked_until: i64,
    last_failure_at: i64,
}

#[cfg(test)]
struct PasswordOpGuard {
    active: Arc<AtomicUsize>,
}

#[cfg(test)]
impl PasswordOpGuard {
    fn enter(active: &Arc<AtomicUsize>, peak: &Arc<AtomicUsize>) -> Self {
        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(cur, Ordering::SeqCst);
        Self {
            active: Arc::clone(active),
        }
    }
}

#[cfg(test)]
impl Drop for PasswordOpGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLocalPart(msg) => write!(f, "Invalid address: {msg}"),
            Self::InvalidTarget(msg) => write!(f, "Invalid forwarding target: {msg}"),
            Self::ReservedLocalPart(lp) => write!(f, "Address '{lp}' is reserved"),
            Self::Tombstoned => {
                write!(
                    f,
                    "This permanent address was recently released and is in cooldown"
                )
            }
            Self::LockedByOther => write!(f, "This address is owned by another user"),
            Self::OwnerRequired => {
                write!(
                    f,
                    "Only the owner of a locked or permanent address can delete it"
                )
            }
            Self::NotFound => write!(f, "Not found"),
            Self::LockLimitReached => {
                write!(
                    f,
                    "You have reached your maximum number of locked addresses"
                )
            }
            Self::PermanentLimitReached => {
                write!(
                    f,
                    "You have reached your maximum number of permanent address slots"
                )
            }
            Self::StorageFull => write!(f, "Server mail storage quota is currently full"),
            Self::PermanentDisabled => {
                write!(
                    f,
                    "Permanent addresses are disabled in unauthenticated mode"
                )
            }
            Self::PasswordRequired => write!(f, "Password required"),
            Self::WrongPassword => write!(f, "Incorrect password"),
            Self::PasswordRateLimited(wait) => write!(
                f,
                "Too many incorrect password attempts; please wait {wait}s before retrying"
            ),
            Self::EmailNotVerified => write!(
                f,
                "Forwarding email address is not confirmed yet. Check the recipient inbox for the confirmation link"
            ),
            Self::VerifyCooldown(wait) => write!(
                f,
                "Please wait {wait}s before requesting another confirmation email for this address"
            ),
            Self::VerifyLimitReached => write!(f, "Daily confirmation email limit reached"),
            Self::Internal(msg) => write!(f, "Internal error: {msg}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Db(e) => write!(f, "Database error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AddressView {
    pub local_part: String,
    pub email: String,
    pub is_permanent: bool,
    pub locked: bool,
    pub owned_by_me: bool,
    pub owner_name: Option<String>,
    pub created_at: i64,
    pub locked_until: Option<i64>,
    pub extensions: i64,
    pub message_count: i64,
    pub unread_count: i64,
    pub forward_email_enabled: bool,
    pub forward_webhook_enabled: bool,
    pub forward_keep_copy: bool,
    pub forward_email_override: Option<String>,
    pub forward_webhook_override_set: bool,
    pub forward_webhook_override_masked: Option<String>,
    pub effective_forward_email: Option<String>,
    pub effective_forward_email_verified: bool,
    pub effective_forward_webhook_set: bool,
    pub effective_forward_webhook_masked: Option<String>,
    pub last_forward_at: Option<i64>,
    pub last_forward_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserSettingsView {
    pub default_forward_email: Option<String>,
    pub default_forward_email_verified: bool,
    pub default_forward_webhook_set: bool,
    pub default_forward_webhook_masked: Option<String>,
    pub smtp_relay_configured: bool,
    pub relay_from: String,
    pub daily_relay_used: usize,
    pub daily_relay_limit: usize,
}

#[derive(Debug, Clone)]
pub struct ForwardingPatch {
    pub forward_email_enabled: Option<bool>,
    pub forward_webhook_enabled: Option<bool>,
    pub forward_keep_copy: Option<bool>,
    pub forward_email_override: Option<String>,
    pub clear_email_override: bool,
    pub forward_webhook_override: Option<String>,
    pub clear_webhook_override: bool,
}

#[derive(Debug, Clone)]
pub enum VerifyPrep {
    AlreadyVerified,
    SuppressedRefused,
    SendToken {
        token: String,
        token_hash: String,
        email_display: String,
        day_key: i64,
    },
}

#[derive(Debug, Clone)]
pub struct PendingVerificationInfo {
    pub email_display: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyDecisionOutcome {
    Confirmed { email_display: String },
    Refused { email_display: String },
    InvalidOrExpired,
}

#[derive(Debug, Clone)]
pub enum DeliveryPlan {
    Blackhole,
    Deliver {
        routed_local_part: String,
        owner_id: Option<String>,
        is_permanent: bool,
        no_store: bool,
        forward_email_enabled: bool,
        forward_email_target: Option<String>,
        forward_webhook_enabled: bool,
        forward_webhook_target: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageSummary {
    pub id: String,
    pub local_part: String,
    pub envelope_from: String,
    pub header_from: String,
    pub header_to: String,
    pub subject: String,
    pub snippet: String,
    pub size_bytes: i64,
    pub has_attachments: bool,
    pub received_at: i64,
    pub first_read_at: Option<i64>,
    pub expires_at: i64,
    pub unread_ttl_secs: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageDetail {
    pub id: String,
    pub local_part: String,
    pub email: String,
    pub envelope_from: String,
    pub envelope_to: String,
    pub header_from: String,
    pub header_to: String,
    pub subject: String,
    pub size_bytes: i64,
    pub received_at: i64,
    pub first_read_at: Option<i64>,
    pub expires_at: i64,
    pub unread_ttl_secs: i64,
    pub text_body: Option<String>,
    pub html_srcdoc: Option<String>,
    pub blocked_remote_images: bool,
    pub blocked_remote_image_count: usize,
    pub attachments: Vec<AttachmentMeta>,
}

#[derive(Debug, Clone)]
pub enum RawBlob {
    Gzip(Vec<u8>),
    Plain(Vec<u8>),
}

#[derive(Debug, Clone, Default)]
pub struct SweepStats {
    pub expired_locks: usize,
    pub expired_messages: usize,
    pub idle_addresses: usize,
    pub expired_tombstones: usize,
    pub unlinked_blobs: usize,
    pub orphan_blobs: usize,
}

/// Invariant: every DB write is serialized on this single `Mutex<Connection>`,
/// which guarantees race-free slot-cap (`MAX_PERMANENT_PER_USER` / `MAX_LOCKS_PER_USER`)
/// and tombstone checks inside transactions. Never hold this mutex across network I/O.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    config: Arc<Config>,
    pending_blobs: Arc<Mutex<HashSet<String>>>,
    password_failures: Arc<Mutex<HashMap<String, PasswordThrottleState>>>,
    #[cfg(test)]
    password_active: Arc<AtomicUsize>,
    #[cfg(test)]
    password_peak: Arc<AtomicUsize>,
}

pub(crate) struct PendingBlobGuard {
    pending: Arc<Mutex<HashSet<String>>>,
    msg_id: String,
}

impl Drop for PendingBlobGuard {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| {
                tracing::error!("pending_blobs mutex poisoned; recovering");
                poisoned.into_inner()
            })
            .remove(&self.msg_id);
    }
}

pub struct QuotaGuard {
    store: Store,
    user_id: String,
    day_key: i64,
    armed: bool,
}

impl QuotaGuard {
    pub fn new(store: Store, user_id: String, day_key: i64) -> Self {
        Self {
            store,
            user_id,
            day_key,
            armed: true,
        }
    }

    pub fn disarm(mut self) {
        self.armed = false;
    }

    pub async fn refund_now(mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let store = self.store.clone();
        let user_id = self.user_id.clone();
        let day_key = self.day_key;
        let _ = tokio::task::spawn_blocking(move || {
            store.refund_relay_quota(&user_id, day_key);
        })
        .await;
    }
}

impl Drop for QuotaGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let store = self.store.clone();
        let user_id = self.user_id.clone();
        let day_key = self.day_key;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                store.refund_relay_quota(&user_id, day_key);
            });
        } else {
            store.refund_relay_quota(&user_id, day_key);
        }
    }
}

impl Store {
    pub fn open(config: Arc<Config>) -> Result<Self, StoreError> {
        fs::create_dir_all(&config.data_dir)?;
        if let Err(e) = fs::set_permissions(&config.data_dir, Permissions::from_mode(0o700)) {
            tracing::warn!(
                path = %config.data_dir.display(),
                error = %e,
                "Could not chmod data_dir to 0700 (continuing; common on container bind mounts)"
            );
        }
        let blobs = config.blobs_dir();
        fs::create_dir_all(&blobs)?;
        if let Err(e) = fs::set_permissions(&blobs, Permissions::from_mode(0o700)) {
            tracing::warn!(
                path = %blobs.display(),
                error = %e,
                "Could not chmod blobs dir to 0700 (continuing)"
            );
        }

        let db_path = config.db_path();
        let mut conn = Connection::open(&db_path)?;
        let _ = fs::set_permissions(&db_path, Permissions::from_mode(0o600));

        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "cache_size", -1024)?;
        conn.pragma_update(None, "mmap_size", 0)?;

        Self::init_and_migrate(&mut conn, &config)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            config,
            pending_blobs: Arc::new(Mutex::new(HashSet::new())),
            password_failures: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            password_active: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            password_peak: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[cfg(test)]
    pub fn password_concurrency_peak(&self) -> usize {
        self.password_peak.load(Ordering::SeqCst)
    }

    pub(super) fn hash_lock_password(&self, password: &str) -> Result<String, StoreError> {
        use argon2::password_hash::{PasswordHasher, SaltString};
        #[cfg(test)]
        let _guard = PasswordOpGuard::enter(&self.password_active, &self.password_peak);
        let salt_bytes: [u8; 16] = rand::random();
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| StoreError::Internal(format!("salt encoding failed: {e}")))?;
        argon2::Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| StoreError::Internal(format!("password hashing failed: {e}")))
    }

    fn verify_lock_password(&self, hash: &str, password: &str) -> bool {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        #[cfg(test)]
        let _guard = PasswordOpGuard::enter(&self.password_active, &self.password_peak);
        let Ok(parsed) = PasswordHash::new(hash) else {
            return false;
        };
        argon2::Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }

    /// Check access to an address that carries a `lock_password_hash`, with
    /// per-address exponential backoff on repeated wrong guesses so brute-force
    /// attempts cannot guess passwords or starve the Argon2 concurrency budget.
    /// `None` -> PasswordRequired, throttled -> PasswordRateLimited,
    /// mismatch -> WrongPassword, match -> Ok.
    pub(super) fn check_password_gate(
        &self,
        throttle_key: &str,
        hash: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let Some(pw) = password else {
            return Err(StoreError::PasswordRequired);
        };

        {
            let map = self
                .password_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(state) = map.get(throttle_key)
                && state.locked_until > now
            {
                return Err(StoreError::PasswordRateLimited(state.locked_until - now));
            }
        }

        if self.verify_lock_password(hash, pw) {
            self.password_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(throttle_key);
            return Ok(());
        }

        let mut map = self
            .password_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry(throttle_key.to_string())
            .or_insert(PasswordThrottleState {
                failures: 0,
                locked_until: 0,
                last_failure_at: now,
            });
        if now.saturating_sub(entry.last_failure_at) > PASSWORD_THROTTLE_RESET_SECS {
            entry.failures = 0;
            entry.locked_until = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure_at = now;
        if entry.failures >= PASSWORD_THROTTLE_THRESHOLD {
            let exp = (entry.failures - PASSWORD_THROTTLE_THRESHOLD).min(8);
            let delay = (2i64.saturating_pow(exp)).min(PASSWORD_THROTTLE_MAX_SECS);
            entry.locked_until = now.saturating_add(delay);
        }
        if map.len() > 4096 {
            map.retain(|_, s| {
                s.locked_until > now
                    || now.saturating_sub(s.last_failure_at) <= PASSWORD_THROTTLE_RESET_SECS
            });
        }
        Err(StoreError::WrongPassword)
    }

    pub(super) fn preverify_address_password(
        &self,
        lp: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<Option<String>, StoreError> {
        let target: Option<(String, String)> = {
            let conn = self.lock_conn();
            let direct: Option<String> = conn
                .query_row(
                    "SELECT lock_password_hash FROM addresses
                     WHERE local_part = ?1
                       AND lock_password_hash IS NOT NULL
                       AND (locked_until IS NULL OR locked_until > ?2)",
                    params![lp, now],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            if let Some(h) = direct {
                Some((lp.to_string(), h))
            } else if let Some((base, _)) = lp.split_once('+')
                && !base.is_empty()
            {
                conn.query_row(
                    "SELECT lock_password_hash FROM addresses
                     WHERE local_part = ?1
                       AND lock_password_hash IS NOT NULL
                       AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                    params![base, now],
                    |r| r.get(0),
                )
                .optional()?
                .flatten()
                .map(|h| (base.to_string(), h))
            } else {
                None
            }
        };
        if let Some((key, h)) = target {
            self.check_password_gate(&key, &h, password, now)?;
            return Ok(Some(h));
        }
        Ok(None)
    }

    pub(super) fn preverify_message_password(
        &self,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
        require_live: bool,
    ) -> Result<Option<String>, StoreError> {
        let target: Option<(String, String)> = {
            let conn = self.lock_conn();
            let sql = if require_live {
                "SELECT a.local_part, a.lock_password_hash
                 FROM messages m
                 JOIN addresses a ON a.id = m.address_id
                 WHERE m.id = ?1 AND m.expires_at > ?2
                   AND a.is_permanent = 0
                   AND a.lock_password_hash IS NOT NULL
                   AND (a.locked_until IS NULL OR a.locked_until > ?2)"
            } else {
                "SELECT a.local_part, a.lock_password_hash
                 FROM messages m
                 JOIN addresses a ON a.id = m.address_id
                 WHERE m.id = ?1
                   AND a.is_permanent = 0
                   AND a.lock_password_hash IS NOT NULL
                   AND (a.locked_until IS NULL OR a.locked_until > ?2)"
            };
            conn.query_row(sql, params![msg_id, now], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .optional()?
            .and_then(|(lp, hash)| hash.map(|h| (lp, h)))
        };
        if let Some((key, h)) = target {
            self.check_password_gate(&key, &h, password, now)?;
            return Ok(Some(h));
        }
        Ok(None)
    }

    pub(super) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| {
            tracing::error!("store mutex poisoned; recovering");
            let conn = poisoned.into_inner();
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            conn
        })
    }

    pub(super) fn lock_pending_blobs(&self) -> MutexGuard<'_, HashSet<String>> {
        self.pending_blobs.lock().unwrap_or_else(|poisoned| {
            tracing::error!("pending_blobs mutex poisoned; recovering");
            poisoned.into_inner()
        })
    }

    pub(crate) fn track_pending_blob(&self, msg_id: &str) -> PendingBlobGuard {
        self.lock_pending_blobs().insert(msg_id.to_string());
        PendingBlobGuard {
            pending: self.pending_blobs.clone(),
            msg_id: msg_id.to_string(),
        }
    }
}

impl Store {
    pub fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    pub(super) fn day_key(now: i64) -> i64 {
        now / 86_400
    }

    pub(super) fn load_user_defaults_tx(
        tx: &rusqlite::Transaction<'_>,
        user_id: &str,
    ) -> Result<(Option<String>, Option<String>), rusqlite::Error> {
        Ok(tx
            .query_row(
                "SELECT default_forward_email, default_forward_webhook
                 FROM user_settings WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None)))
    }

    pub(super) fn load_user_defaults_conn(
        conn: &Connection,
        user_id: &str,
    ) -> Result<(Option<String>, Option<String>), rusqlite::Error> {
        Ok(conn
            .query_row(
                "SELECT default_forward_email, default_forward_webhook
                 FROM user_settings WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None)))
    }
}

mod addresses;
mod blobs;
mod delivery;
mod messages;
mod schema;
mod settings;
mod sweep;
mod validation;
mod verify;
