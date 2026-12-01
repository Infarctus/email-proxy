use std::collections::HashSet;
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
type RawAccessRow = (
    Option<String>, // address owner_id
    Option<i64>,    // address locked_until
    i64,            // address is_permanent
    Option<String>, // address lock_password_hash (AUTH_MODE=none password locks)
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

const SCHEMA_VERSION: i64 = 6;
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
    EmailNotVerified,
    VerifyCooldown(i64),
    VerifyLimitReached,
    Internal(String),
    StorageFull,
    Io(std::io::Error),
    Db(rusqlite::Error),
}

const MIN_LOCK_PASSWORD_CHARS: usize = 4;
const MAX_LOCK_PASSWORD_CHARS: usize = 128;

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

    fn hash_lock_password(&self, password: &str) -> Result<String, StoreError> {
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

    /// Check access to an address that carries a `lock_password_hash`.
    /// `None` -> PasswordRequired, mismatch -> WrongPassword, match -> Ok.
    fn check_password_gate(&self, hash: &str, password: Option<&str>) -> Result<(), StoreError> {
        match password {
            None => Err(StoreError::PasswordRequired),
            Some(pw) if self.verify_lock_password(hash, pw) => Ok(()),
            Some(_) => Err(StoreError::WrongPassword),
        }
    }

    fn preverify_address_password(
        &self,
        lp: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<Option<String>, StoreError> {
        let hash: Option<String> = {
            let conn = self.lock_conn();
            conn.query_row(
                "SELECT lock_password_hash FROM addresses
                 WHERE local_part = ?1
                   AND lock_password_hash IS NOT NULL
                   AND (locked_until IS NULL OR locked_until > ?2)",
                params![lp, now],
                |r| r.get(0),
            )
            .optional()?
            .flatten()
        };
        if let Some(h) = hash {
            self.check_password_gate(&h, password)?;
            return Ok(Some(h));
        }
        Ok(None)
    }

    fn preverify_message_password(
        &self,
        msg_id: &str,
        password: Option<&str>,
        live_at: Option<i64>,
    ) -> Result<Option<String>, StoreError> {
        let hash: Option<String> = {
            let conn = self.lock_conn();
            match live_at {
                Some(now) => conn
                    .query_row(
                        "SELECT a.lock_password_hash
                         FROM messages m
                         JOIN addresses a ON a.id = m.address_id
                         WHERE m.id = ?1 AND m.expires_at > ?2
                           AND a.is_permanent = 0
                           AND a.lock_password_hash IS NOT NULL",
                        params![msg_id, now],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten(),
                None => conn
                    .query_row(
                        "SELECT a.lock_password_hash
                         FROM messages m
                         JOIN addresses a ON a.id = m.address_id
                         WHERE m.id = ?1
                           AND a.is_permanent = 0
                           AND a.lock_password_hash IS NOT NULL",
                        params![msg_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten(),
            }
        };
        if let Some(h) = hash {
            self.check_password_gate(&h, password)?;
            return Ok(Some(h));
        }
        Ok(None)
    }

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| {
            tracing::error!("store mutex poisoned; recovering");
            let conn = poisoned.into_inner();
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            conn
        })
    }

    fn lock_pending_blobs(&self) -> MutexGuard<'_, HashSet<String>> {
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

    fn init_and_migrate(conn: &mut Connection, config: &Config) -> Result<(), rusqlite::Error> {
        let user_version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let has_addresses: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='addresses'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);

        if !has_addresses {
            // Fresh DB: create v2 schema directly
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE addresses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    local_part TEXT NOT NULL UNIQUE,
                    owner_id TEXT,
                    owner_name TEXT,
                    created_at INTEGER NOT NULL,
                    last_activity_at INTEGER NOT NULL,
                    locked_until INTEGER,
                    extensions INTEGER NOT NULL DEFAULT 0,
                    is_permanent INTEGER NOT NULL DEFAULT 0,
                    forward_email_enabled INTEGER NOT NULL DEFAULT 0,
                    forward_webhook_enabled INTEGER NOT NULL DEFAULT 0,
                    forward_keep_copy INTEGER NOT NULL DEFAULT 0,
                    forward_email_override TEXT,
                    forward_webhook_override TEXT,
                    last_forward_at INTEGER,
                    last_forward_error TEXT,
                    lock_password_hash TEXT
                );

                CREATE INDEX idx_addresses_owner
                    ON addresses(owner_id, is_permanent, locked_until);
                CREATE INDEX idx_addresses_locked_until
                    ON addresses(locked_until) WHERE locked_until IS NOT NULL;
                CREATE INDEX idx_addresses_last_activity
                    ON addresses(last_activity_at);

                CREATE TABLE messages (
                    id TEXT PRIMARY KEY,
                    address_id INTEGER NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
                    received_at INTEGER NOT NULL,
                    first_read_at INTEGER,
                    extended_until INTEGER,
                    unread_ttl_secs INTEGER NOT NULL DEFAULT 86400,
                    read_ttl_secs INTEGER NOT NULL DEFAULT 14400,
                    expires_at INTEGER GENERATED ALWAYS AS (
                        MAX(
                            MIN(received_at + unread_ttl_secs, COALESCE(first_read_at + read_ttl_secs, received_at + unread_ttl_secs)),
                            COALESCE(extended_until, 0)
                        )
                    ) STORED,
                    size_bytes INTEGER NOT NULL,
                    envelope_from TEXT NOT NULL,
                    envelope_to TEXT NOT NULL,
                    header_from TEXT NOT NULL,
                    header_to TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    has_attachments INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX idx_messages_addr_received
                    ON messages(address_id, received_at DESC);
                CREATE INDEX idx_messages_expires
                    ON messages(expires_at);

                CREATE TABLE user_settings (
                    user_id TEXT PRIMARY KEY,
                    default_forward_email TEXT,
                    default_forward_webhook TEXT,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE tombstones (
                    local_part TEXT PRIMARY KEY,
                    former_owner_id TEXT NOT NULL,
                    released_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX idx_tombstones_expires ON tombstones(expires_at);

                CREATE TABLE user_relay_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );

                CREATE TABLE forward_email_verifications (
                    user_id TEXT NOT NULL,
                    email_canonical TEXT NOT NULL,
                    email_display TEXT NOT NULL,
                    verified_at INTEGER,
                    token_hash TEXT UNIQUE,
                    token_created_at INTEGER,
                    token_expires_at INTEGER,
                    PRIMARY KEY (user_id, email_canonical)
                );
                CREATE INDEX idx_fev_token_hash
                    ON forward_email_verifications(token_hash) WHERE token_hash IS NOT NULL;
                CREATE INDEX idx_fev_expires
                    ON forward_email_verifications(token_expires_at) WHERE verified_at IS NULL;

                CREATE TABLE forward_email_refusals (
                    email_canonical TEXT PRIMARY KEY,
                    refused_at INTEGER NOT NULL
                );

                CREATE TABLE user_verify_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );

                CREATE TABLE storage_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    msg_count INTEGER NOT NULL,
                    msg_bytes INTEGER NOT NULL
                );
                INSERT INTO storage_stats (id, msg_count, msg_bytes)
                    SELECT 1, 0, 0;
                CREATE TRIGGER messages_stats_insert AFTER INSERT ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count + 1, msg_bytes = msg_bytes + NEW.size_bytes
                    WHERE id = 1;
                END;
                CREATE TRIGGER messages_stats_delete AFTER DELETE ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count - 1, msg_bytes = msg_bytes - OLD.size_bytes
                    WHERE id = 1;
                END;
                ",
            )?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
            return Ok(());
        }

        if user_version < 2 {
            let addr_cols = Self::table_columns(conn, "addresses")?;
            let msg_cols = Self::table_columns(conn, "messages")?;

            let tx = conn.transaction()?;

            // 1. Add permanent + forwarding columns to addresses
            let alter_stmts: &[(&str, &str)] = &[
                (
                    "is_permanent",
                    "ALTER TABLE addresses ADD COLUMN is_permanent INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "forward_email_enabled",
                    "ALTER TABLE addresses ADD COLUMN forward_email_enabled INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "forward_webhook_enabled",
                    "ALTER TABLE addresses ADD COLUMN forward_webhook_enabled INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "forward_email_override",
                    "ALTER TABLE addresses ADD COLUMN forward_email_override TEXT",
                ),
                (
                    "forward_webhook_override",
                    "ALTER TABLE addresses ADD COLUMN forward_webhook_override TEXT",
                ),
                (
                    "last_forward_at",
                    "ALTER TABLE addresses ADD COLUMN last_forward_at INTEGER",
                ),
                (
                    "last_forward_error",
                    "ALTER TABLE addresses ADD COLUMN last_forward_error TEXT",
                ),
            ];
            for (col, sql) in alter_stmts {
                if !addr_cols.contains(*col) {
                    tx.execute_batch(sql)?;
                }
            }
            tx.execute_batch(
                "DROP INDEX IF EXISTS idx_addresses_owner;
                 CREATE INDEX IF NOT EXISTS idx_addresses_owner ON addresses(owner_id, is_permanent, locked_until);",
            )?;

            // 2. Rebuild messages table with per-row unread_ttl_secs / read_ttl_secs, preserving extended_until
            if !msg_cols.contains("unread_ttl_secs") {
                let unread = config.unread_ttl_secs;
                let read = config.read_ttl_secs;
                let ext_expr = if msg_cols.contains("extended_until") {
                    "extended_until"
                } else {
                    "NULL"
                };
                tx.execute_batch(&format!(
                    "
                    CREATE TABLE messages_v2 (
                        id TEXT PRIMARY KEY,
                        address_id INTEGER NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
                        received_at INTEGER NOT NULL,
                        first_read_at INTEGER,
                        extended_until INTEGER,
                        unread_ttl_secs INTEGER NOT NULL DEFAULT {unread},
                        read_ttl_secs INTEGER NOT NULL DEFAULT {read},
                        expires_at INTEGER GENERATED ALWAYS AS (
                            MAX(
                                MIN(received_at + unread_ttl_secs, COALESCE(first_read_at + read_ttl_secs, received_at + unread_ttl_secs)),
                                COALESCE(extended_until, 0)
                            )
                        ) STORED,
                        size_bytes INTEGER NOT NULL,
                        envelope_from TEXT NOT NULL,
                        envelope_to TEXT NOT NULL,
                        header_from TEXT NOT NULL,
                        header_to TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        snippet TEXT NOT NULL,
                        has_attachments INTEGER NOT NULL DEFAULT 0
                    );

                    INSERT INTO messages_v2 (
                        id, address_id, received_at, first_read_at, extended_until,
                        unread_ttl_secs, read_ttl_secs,
                        size_bytes, envelope_from, envelope_to, header_from, header_to,
                        subject, snippet, has_attachments
                    )
                    SELECT
                        id, address_id, received_at, first_read_at, {ext_expr},
                        {unread}, {read},
                        size_bytes, envelope_from, envelope_to, header_from, header_to,
                        subject, snippet, has_attachments
                    FROM messages;

                    DROP TABLE messages;
                    ALTER TABLE messages_v2 RENAME TO messages;

                    CREATE INDEX idx_messages_addr_received
                        ON messages(address_id, received_at DESC);
                    CREATE INDEX idx_messages_expires
                        ON messages(expires_at);
                    "
                ))?;
            }

            // 3. Create supporting tables
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS user_settings (
                    user_id TEXT PRIMARY KEY,
                    default_forward_email TEXT,
                    default_forward_webhook TEXT,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tombstones (
                    local_part TEXT PRIMARY KEY,
                    former_owner_id TEXT NOT NULL,
                    released_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tombstones_expires ON tombstones(expires_at);

                CREATE TABLE IF NOT EXISTS user_relay_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );
                ",
            )?;

            tx.pragma_update(None, "user_version", 2)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v2");
        }

        if user_version < 3 {
            let addr_cols = Self::table_columns(conn, "addresses")?;
            let tx = conn.transaction()?;
            if !addr_cols.contains("forward_keep_copy") {
                tx.execute_batch(
                    "ALTER TABLE addresses ADD COLUMN forward_keep_copy INTEGER NOT NULL DEFAULT 0;
                     UPDATE addresses SET forward_keep_copy = 1 WHERE is_permanent = 0;",
                )?;
            }
            tx.pragma_update(None, "user_version", 3)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v3");
        }

        if user_version < 4 {
            // Running storage counters maintained by triggers on `messages`,
            // so per-ingest quota checks do not scan the whole corpus.
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS storage_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    msg_count INTEGER NOT NULL,
                    msg_bytes INTEGER NOT NULL
                );
                INSERT INTO storage_stats (id, msg_count, msg_bytes)
                    SELECT 1, COUNT(*), COALESCE(SUM(size_bytes), 0) FROM messages
                    WHERE true
                    ON CONFLICT(id) DO NOTHING;
                DROP TRIGGER IF EXISTS messages_stats_insert;
                CREATE TRIGGER messages_stats_insert AFTER INSERT ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count + 1, msg_bytes = msg_bytes + NEW.size_bytes
                    WHERE id = 1;
                END;
                DROP TRIGGER IF EXISTS messages_stats_delete;
                CREATE TRIGGER messages_stats_delete AFTER DELETE ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count - 1, msg_bytes = msg_bytes - OLD.size_bytes
                    WHERE id = 1;
                END;
                ",
            )?;
            tx.pragma_update(None, "user_version", 4)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v4");
        }

        if user_version < 5 {
            // Password-locked addresses for unauthenticated (AUTH_MODE=none) deployments.
            let addr_cols = Self::table_columns(conn, "addresses")?;
            let tx = conn.transaction()?;
            if !addr_cols.contains("lock_password_hash") {
                tx.execute_batch("ALTER TABLE addresses ADD COLUMN lock_password_hash TEXT;")?;
            }
            tx.pragma_update(None, "user_version", 5)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v5");
        }

        if user_version < 6 {
            // Per-account email forwarding opt-in verification and global permanent refusals.
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS forward_email_verifications (
                    user_id TEXT NOT NULL,
                    email_canonical TEXT NOT NULL,
                    email_display TEXT NOT NULL,
                    verified_at INTEGER,
                    token_hash TEXT UNIQUE,
                    token_created_at INTEGER,
                    token_expires_at INTEGER,
                    PRIMARY KEY (user_id, email_canonical)
                );
                CREATE INDEX IF NOT EXISTS idx_fev_token_hash
                    ON forward_email_verifications(token_hash) WHERE token_hash IS NOT NULL;
                CREATE INDEX IF NOT EXISTS idx_fev_expires
                    ON forward_email_verifications(token_expires_at) WHERE verified_at IS NULL;

                CREATE TABLE IF NOT EXISTS forward_email_refusals (
                    email_canonical TEXT PRIMARY KEY,
                    refused_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_verify_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );
                ",
            )?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v{SCHEMA_VERSION}");
        }

        Ok(())
    }

    fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, rusqlite::Error> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(cols)
    }

    pub fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    fn day_key(now: i64) -> i64 {
        now / 86_400
    }

    pub fn format_email(&self, local_part: &str) -> String {
        format!("{local_part}@{}", self.config.mail_domain)
    }

    fn is_reserved_local_part(&self, lp: &str) -> bool {
        if RESERVED_LOCAL_PARTS.contains(&lp) {
            return true;
        }
        if let Some(relay_lp) = self.config.relay_from_local_part_on_domain()
            && lp == relay_lp
        {
            return true;
        }
        false
    }

    pub fn normalize_local_part(input: &str, domain: &str) -> Result<String, StoreError> {
        let trimmed = input.trim().to_ascii_lowercase();
        let lp = if let Some((left, right)) = trimmed.split_once('@') {
            if right != domain {
                return Err(StoreError::InvalidLocalPart(format!(
                    "Only @{domain} addresses are supported"
                )));
            }
            left
        } else {
            trimmed.as_str()
        };

        if lp.is_empty() || lp.len() > 64 {
            return Err(StoreError::InvalidLocalPart(
                "Local part must be 1 to 64 characters".to_string(),
            ));
        }
        if lp.starts_with('.') || lp.ends_with('.') || lp.contains("..") {
            return Err(StoreError::InvalidLocalPart(
                "Invalid dots in local part".to_string(),
            ));
        }
        if !lp.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-')
        }) {
            return Err(StoreError::InvalidLocalPart(
                "Only letters, digits, and . _ + - are allowed".to_string(),
            ));
        }

        Ok(lp.to_string())
    }

    pub fn validate_forward_email(input: &str, mail_domain: &str) -> Result<String, StoreError> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err(StoreError::InvalidTarget(
                "Invalid email address length".to_string(),
            ));
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
        {
            return Err(StoreError::InvalidTarget(
                "Invalid characters in email address".to_string(),
            ));
        }
        let (local, domain_raw) = trimmed
            .split_once('@')
            .ok_or_else(|| StoreError::InvalidTarget("Email must contain '@'".to_string()))?;
        if local.is_empty() || local.len() > 64 || domain_raw.contains('@') {
            return Err(StoreError::InvalidTarget(
                "Invalid email address format".to_string(),
            ));
        }
        let domain = domain_raw.to_ascii_lowercase();
        if domain == mail_domain || domain.ends_with(&format!(".{mail_domain}")) {
            return Err(StoreError::InvalidTarget(format!(
                "Cannot forward to @{mail_domain} (prevents forwarding loops)"
            )));
        }
        if !domain.contains('.')
            || domain.len() > 253
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(StoreError::InvalidTarget(
                "Invalid destination domain".to_string(),
            ));
        }
        Ok(format!("{local}@{domain}"))
    }

    /// Strict anchored Discord webhook URL validator (SSRF-proof: no IP literals, no query/fragment,
    /// only discord.com / canary.discord.com / ptb.discord.com).
    pub fn validate_discord_webhook(input: &str) -> Result<String, StoreError> {
        let trimmed = input.trim();
        let rest = trimmed.strip_prefix("https://").ok_or_else(|| {
            StoreError::InvalidTarget("Webhook must start with https://".to_string())
        })?;

        if rest.contains('?')
            || rest.contains('#')
            || rest.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(StoreError::InvalidTarget(
                "Webhook URL must not contain query strings, fragments, or whitespace".to_string(),
            ));
        }

        let (host, path) = rest
            .split_once('/')
            .ok_or_else(|| StoreError::InvalidTarget("Invalid Discord webhook URL".to_string()))?;
        let host_lower = host.to_ascii_lowercase();
        if !matches!(
            host_lower.as_str(),
            "discord.com" | "canary.discord.com" | "ptb.discord.com"
        ) {
            return Err(StoreError::InvalidTarget(
                "Webhook host must be discord.com, canary.discord.com, or ptb.discord.com"
                    .to_string(),
            ));
        }

        let trimmed_path = path.strip_suffix('/').unwrap_or(path);
        let parts: Vec<&str> = trimmed_path.split('/').collect();
        if parts.len() != 4 || parts[0] != "api" || parts[1] != "webhooks" {
            return Err(StoreError::InvalidTarget(
                "Webhook path must be /api/webhooks/<id>/<token>".to_string(),
            ));
        }
        let id = parts[2];
        let token = parts[3];
        if !(15..=25).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(StoreError::InvalidTarget(
                "Invalid Discord webhook ID".to_string(),
            ));
        }
        if !(30..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(StoreError::InvalidTarget(
                "Invalid Discord webhook token".to_string(),
            ));
        }

        Ok(format!("https://{host_lower}/api/webhooks/{id}/{token}"))
    }

    pub fn mask_discord_webhook(url: &str) -> String {
        if let Some(rest) = url.strip_prefix("https://") {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() >= 5 {
                let id = parts[3];
                let id_preview = if id.len() > 6 {
                    format!("{}…{}", &id[..4], &id[id.len() - 2..])
                } else {
                    id.to_string()
                };
                return format!("https://{}/api/webhooks/{id_preview}/••••••••", parts[0]);
            }
        }
        "https://discord.com/api/webhooks/••••••••".to_string()
    }

    fn validate_msg_id(msg_id: &str) -> Result<String, StoreError> {
        Uuid::parse_str(msg_id)
            .map(|u| u.to_string())
            .map_err(|_| StoreError::NotFound)
    }

    pub fn blob_path(&self, msg_id: &str) -> PathBuf {
        self.config.blobs_dir().join(format!("{msg_id}.eml"))
    }

    fn blob_path_checked(&self, msg_id: &str) -> Result<PathBuf, StoreError> {
        let valid = Self::validate_msg_id(msg_id)?;
        Ok(self.blob_path(&valid))
    }

    fn is_gzip(bytes: &[u8]) -> bool {
        bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
    }

    fn compress_gzip(raw: &[u8]) -> Result<Vec<u8>, StoreError> {
        let mut encoder =
            GzEncoder::new(Vec::with_capacity(raw.len() / 3 + 64), Compression::new(4));
        encoder.write_all(raw)?;
        Ok(encoder.finish()?)
    }

    fn decompress_if_gzip(&self, disk_bytes: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        if !Self::is_gzip(&disk_bytes) {
            return Ok(disk_bytes);
        }
        let max_out = self.config.max_message_bytes.saturating_add(65536) as u64;
        let mut decoder = GzDecoder::new(&disk_bytes[..]).take(max_out + 1);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        if out.len() as u64 > max_out {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Decompressed message exceeds safety limit",
            )));
        }
        Ok(out)
    }

    fn write_blob_atomic(&self, msg_id: &str, raw: &[u8]) -> Result<(PathBuf, usize), StoreError> {
        let compressed = Self::compress_gzip(raw)?;
        let disk_len = compressed.len();
        let blobs_dir = self.config.blobs_dir();
        let tmp_name = format!(".tmp-{}-{}", msg_id, Uuid::new_v4());
        let tmp_path = blobs_dir.join(tmp_name);
        let final_path = self.blob_path(msg_id);

        let write_result = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(&compressed)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, &final_path)?;
            if let Ok(dir) = File::open(&blobs_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(StoreError::Io(e));
        }
        Ok((final_path, disk_len))
    }

    fn unlink_blobs(&self, ids: &[String]) -> usize {
        let mut count = 0;
        for id in ids {
            let Ok(p) = self.blob_path_checked(id) else {
                continue;
            };
            match fs::remove_file(&p) {
                Ok(()) => count += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(path = %p.display(), error = %e, "Failed to unlink blob"),
            }
        }
        count
    }

    fn purge_expired_lock_for_local_part(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        now: i64,
    ) -> Result<Vec<String>, rusqlite::Error> {
        let expired_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM addresses
                 WHERE local_part = ?1
                   AND is_permanent = 0
                   AND locked_until IS NOT NULL
                   AND locked_until <= ?2",
                params![local_part, now],
                |row| row.get(0),
            )
            .optional()?;

        let Some(addr_id) = expired_id else {
            return Ok(Vec::new());
        };

        let mut stmt = tx.prepare("SELECT id FROM messages WHERE address_id = ?1")?;
        let blob_ids: Vec<String> = stmt
            .query_map(params![addr_id], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        tx.execute("DELETE FROM addresses WHERE id = ?1", params![addr_id])?;
        Ok(blob_ids)
    }

    fn check_tombstone_tx(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        user_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT former_owner_id, expires_at FROM tombstones WHERE local_part = ?1",
                params![local_part],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((former_owner, expires_at)) = row {
            if expires_at > now && former_owner != user_id {
                return Err(StoreError::Tombstoned);
            }
            if expires_at <= now || former_owner == user_id {
                tx.execute(
                    "DELETE FROM tombstones WHERE local_part = ?1",
                    params![local_part],
                )?;
            }
        }
        Ok(())
    }

    fn check_base_tombstone_readonly_tx(
        tx: &rusqlite::Transaction<'_>,
        base_local_part: &str,
        user_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT former_owner_id, expires_at FROM tombstones WHERE local_part = ?1",
                params![base_local_part],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((former_owner, expires_at)) = row
            && expires_at > now
            && former_owner != user_id
        {
            return Err(StoreError::Tombstoned);
        }
        Ok(())
    }

    fn is_tombstoned_active_tx(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        now: i64,
    ) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE local_part = ?1 AND expires_at > ?2",
                params![local_part, now],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn is_tombstoned_or_base_tx(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        now: i64,
    ) -> Result<bool, rusqlite::Error> {
        if Self::is_tombstoned_active_tx(tx, local_part, now)? {
            return Ok(true);
        }
        if let Some((base, _)) = local_part.split_once('+')
            && !base.is_empty()
            && Self::is_tombstoned_active_tx(tx, base, now)?
        {
            return Ok(true);
        }
        Ok(false)
    }

    fn load_user_defaults_tx(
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

    fn load_user_defaults_conn(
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

    fn daily_relay_used_conn(
        conn: &Connection,
        user_id: &str,
        now: i64,
    ) -> Result<usize, rusqlite::Error> {
        let count: i64 = conn
            .query_row(
                "SELECT count FROM user_relay_usage WHERE user_id = ?1 AND day_key = ?2",
                params![user_id, Self::day_key(now)],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        Ok(count.max(0) as usize)
    }

    // ---- Email Forwarding Verification & Permanent Refusals ----

    pub fn canonical_email(email: &str) -> String {
        email.trim().to_ascii_lowercase()
    }

    pub fn is_valid_verify_token_format(token: &str) -> bool {
        token.len() == VERIFY_TOKEN_STR_LEN
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }

    fn generate_verify_token() -> String {
        let mut bytes = [0u8; VERIFY_TOKEN_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn hash_verify_token(token: &str) -> String {
        let digest = digest::digest(&digest::SHA256, token.as_bytes());
        let mut hex = String::with_capacity(64);
        for b in digest.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn is_email_refused_conn(
        conn: &Connection,
        email_canonical: &str,
    ) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM forward_email_refusals WHERE email_canonical = ?1",
                params![email_canonical],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn is_email_verified_for_user_conn(
        conn: &Connection,
        user_id: &str,
        email: &str,
    ) -> Result<bool, rusqlite::Error> {
        let canonical = Self::canonical_email(email);
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM forward_email_verifications v
                 LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
                 WHERE v.user_id = ?1
                   AND v.email_canonical = ?2
                   AND v.verified_at IS NOT NULL
                   AND r.email_canonical IS NULL",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn load_verified_emails_conn(
        conn: &Connection,
        user_id: &str,
    ) -> Result<HashSet<String>, rusqlite::Error> {
        let mut stmt = conn.prepare(
            "SELECT v.email_canonical
             FROM forward_email_verifications v
             LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
             WHERE v.user_id = ?1
               AND v.verified_at IS NOT NULL
               AND r.email_canonical IS NULL",
        )?;
        let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    pub fn is_email_verified_for_user(
        &self,
        user_id: &str,
        email: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock_conn();
        Ok(Self::is_email_verified_for_user_conn(
            &conn, user_id, email,
        )?)
    }

    pub fn is_user_configured_forward_email(
        &self,
        user_id: &str,
        raw_email: &str,
    ) -> Result<Option<String>, StoreError> {
        let valid = Self::validate_forward_email(raw_email, &self.config.mail_domain)?;
        let canonical = Self::canonical_email(&valid);
        let conn = self.lock_conn();
        let from_default: Option<String> = conn
            .query_row(
                "SELECT default_forward_email
                 FROM user_settings
                 WHERE user_id = ?1
                   AND default_forward_email IS NOT NULL
                   AND LOWER(default_forward_email) = ?2",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?;
        if from_default.is_some() {
            return Ok(from_default);
        }
        let from_override: Option<String> = if self.config.auth.mode
            == crate::config::AuthMode::None
            && user_id == self.config.auth.anonymous_user_id
        {
            conn.query_row(
                "SELECT forward_email_override
                 FROM addresses
                 WHERE (owner_id = ?1 OR (owner_id IS NULL AND lock_password_hash IS NOT NULL))
                   AND forward_email_override IS NOT NULL
                   AND LOWER(forward_email_override) = ?2
                 LIMIT 1",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?
        } else {
            conn.query_row(
                "SELECT forward_email_override
                 FROM addresses
                 WHERE owner_id = ?1
                   AND forward_email_override IS NOT NULL
                   AND LOWER(forward_email_override) = ?2
                 LIMIT 1",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?
        };
        Ok(from_override)
    }

    /// Prepare a per-account verification token for `raw_email`.
    /// Enforces cooldown and daily cap BEFORE checking global refusals so
    /// refused addresses cannot be distinguished from pending ones.
    pub fn prepare_email_verification(
        &self,
        user_id: &str,
        raw_email: &str,
        now: i64,
    ) -> Result<VerifyPrep, StoreError> {
        let email_display = Self::validate_forward_email(raw_email, &self.config.mail_domain)?;
        let canonical = Self::canonical_email(&email_display);
        let day_key = Self::day_key(now);

        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let existing: Option<(Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT verified_at, token_created_at
                 FROM forward_email_verifications
                 WHERE user_id = ?1 AND email_canonical = ?2",
                params![user_id, canonical],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let refused = Self::is_email_refused_conn(&tx, &canonical)?;

        if let Some((Some(_), _)) = existing
            && !refused
        {
            tx.commit()?;
            return Ok(VerifyPrep::AlreadyVerified);
        }

        if let Some((_, Some(created_at))) = existing {
            let elapsed = now.saturating_sub(created_at);
            if elapsed < VERIFY_RESEND_COOLDOWN_SECS {
                let wait = (VERIFY_RESEND_COOLDOWN_SECS - elapsed).max(1);
                tx.commit()?;
                return Err(StoreError::VerifyCooldown(wait));
            }
        }

        let used: i64 = tx
            .query_row(
                "SELECT count FROM user_verify_usage WHERE user_id = ?1 AND day_key = ?2",
                params![user_id, day_key],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if used as usize >= self.config.max_verify_emails_per_user_per_day {
            tx.commit()?;
            return Err(StoreError::VerifyLimitReached);
        }

        tx.execute(
            "INSERT INTO user_verify_usage (user_id, day_key, count)
             VALUES (?1, ?2, 1)
             ON CONFLICT(user_id, day_key) DO UPDATE SET count = count + 1",
            params![user_id, day_key],
        )?;

        if refused {
            // Record cooldown timestamp identically to a real send without creating a usable token.
            tx.execute(
                "INSERT INTO forward_email_verifications
                    (user_id, email_canonical, email_display, verified_at, token_hash, token_created_at, token_expires_at)
                 VALUES (?1, ?2, ?3, NULL, NULL, ?4, NULL)
                 ON CONFLICT(user_id, email_canonical) DO UPDATE SET
                    email_display = excluded.email_display,
                    verified_at = NULL,
                    token_hash = NULL,
                    token_created_at = excluded.token_created_at,
                    token_expires_at = NULL",
                params![user_id, canonical, email_display, now],
            )?;
            tx.commit()?;
            return Ok(VerifyPrep::SuppressedRefused);
        }

        let token = Self::generate_verify_token();
        let token_hash = Self::hash_verify_token(&token);
        let expires_at = now.saturating_add(self.config.verify_token_ttl_secs);

        tx.execute(
            "INSERT INTO forward_email_verifications
                (user_id, email_canonical, email_display, verified_at, token_hash, token_created_at, token_expires_at)
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)
             ON CONFLICT(user_id, email_canonical) DO UPDATE SET
                email_display = excluded.email_display,
                verified_at = NULL,
                token_hash = excluded.token_hash,
                token_created_at = excluded.token_created_at,
                token_expires_at = excluded.token_expires_at",
            params![user_id, canonical, email_display, token_hash, now, expires_at],
        )?;
        tx.commit()?;

        Ok(VerifyPrep::SendToken {
            token,
            token_hash,
            email_display,
            day_key,
        })
    }

    /// Roll back a failed background confirmation send without clobbering any newer token.
    pub fn rollback_verify_send(&self, user_id: &str, token_hash: &str, day_key: i64) {
        let mut conn = self.lock_conn();
        let Ok(tx) = conn.transaction() else {
            return;
        };
        let _ = tx.execute(
            "UPDATE user_verify_usage
             SET count = MAX(count - 1, 0)
             WHERE user_id = ?1 AND day_key = ?2",
            params![user_id, day_key],
        );
        let _ = tx.execute(
            "DELETE FROM user_verify_usage
             WHERE user_id = ?1 AND day_key = ?2 AND count <= 0",
            params![user_id, day_key],
        );
        let _ = tx.execute(
            "UPDATE forward_email_verifications
             SET token_hash = NULL, token_created_at = NULL, token_expires_at = NULL
             WHERE user_id = ?1 AND token_hash = ?2 AND verified_at IS NULL",
            params![user_id, token_hash],
        );
        let _ = tx.commit();
    }

    pub fn lookup_verification_token(
        &self,
        token: &str,
        now: i64,
    ) -> Result<Option<PendingVerificationInfo>, StoreError> {
        if !Self::is_valid_verify_token_format(token) {
            return Ok(None);
        }
        let token_hash = Self::hash_verify_token(token);
        let conn = self.lock_conn();
        let email_display: Option<String> = conn
            .query_row(
                "SELECT v.email_display
                 FROM forward_email_verifications v
                 LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
                 WHERE v.token_hash = ?1
                   AND v.verified_at IS NULL
                   AND v.token_expires_at > ?2
                   AND r.email_canonical IS NULL",
                params![token_hash, now],
                |r| r.get(0),
            )
            .optional()?;
        Ok(email_display.map(|email_display| PendingVerificationInfo { email_display }))
    }

    pub fn confirm_verification_token(
        &self,
        token: &str,
        now: i64,
    ) -> Result<VerifyDecisionOutcome, StoreError> {
        if !Self::is_valid_verify_token_format(token) {
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        }
        let token_hash = Self::hash_verify_token(token);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT v.user_id, v.email_canonical, v.email_display
                 FROM forward_email_verifications v
                 LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
                 WHERE v.token_hash = ?1
                   AND v.verified_at IS NULL
                   AND v.token_expires_at > ?2
                   AND r.email_canonical IS NULL",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((user_id, email_canonical, email_display)) = row else {
            tx.commit()?;
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        };

        tx.execute(
            "UPDATE forward_email_verifications
             SET verified_at = ?1, token_hash = NULL, token_expires_at = NULL
             WHERE user_id = ?2 AND email_canonical = ?3",
            params![now, user_id, email_canonical],
        )?;
        tx.commit()?;
        Ok(VerifyDecisionOutcome::Confirmed { email_display })
    }

    pub fn refuse_verification_token(
        &self,
        token: &str,
        now: i64,
    ) -> Result<VerifyDecisionOutcome, StoreError> {
        if !Self::is_valid_verify_token_format(token) {
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        }
        let token_hash = Self::hash_verify_token(token);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT email_canonical, email_display
                 FROM forward_email_verifications
                 WHERE token_hash = ?1
                   AND verified_at IS NULL
                   AND token_expires_at > ?2",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((email_canonical, email_display)) = row else {
            tx.commit()?;
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        };

        tx.execute(
            "INSERT INTO forward_email_refusals (email_canonical, refused_at)
             VALUES (?1, ?2)
             ON CONFLICT(email_canonical) DO NOTHING",
            params![email_canonical, now],
        )?;
        tx.execute(
            "DELETE FROM forward_email_verifications WHERE email_canonical = ?1",
            params![email_canonical],
        )?;
        tx.execute(
            "UPDATE addresses
             SET forward_email_enabled = 0
             WHERE LOWER(forward_email_override) = ?1
                OR (
                    forward_email_override IS NULL
                    AND (
                        owner_id IN (
                            SELECT user_id FROM user_settings WHERE LOWER(default_forward_email) = ?1
                        )
                        OR (
                            owner_id IS NULL
                            AND lock_password_hash IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM user_settings
                                WHERE user_id = ?2 AND LOWER(default_forward_email) = ?1
                            )
                        )
                    )
                )",
            params![email_canonical, self.config.auth.anonymous_user_id],
        )?;
        tx.commit()?;
        Ok(VerifyDecisionOutcome::Refused { email_display })
    }

    // ---- User Settings ----

    pub fn get_user_settings(
        &self,
        user_id: &str,
        now: i64,
    ) -> Result<UserSettingsView, StoreError> {
        let conn = self.lock_conn();
        let (raw_email, raw_webhook) = Self::load_user_defaults_conn(&conn, user_id)?;
        let email = if self.config.enable_email_forwarding {
            raw_email
        } else {
            None
        };
        let default_forward_email_verified = match &email {
            Some(e) => Self::is_email_verified_for_user_conn(&conn, user_id, e)?,
            None => false,
        };
        let webhook = if self.config.enable_discord_forwarding {
            raw_webhook
        } else {
            None
        };
        let daily_relay_used = if self.config.enable_email_forwarding {
            Self::daily_relay_used_conn(&conn, user_id, now)?
        } else {
            0
        };
        Ok(UserSettingsView {
            default_forward_email: email,
            default_forward_email_verified,
            default_forward_webhook_set: webhook.is_some(),
            default_forward_webhook_masked: webhook.as_deref().map(Self::mask_discord_webhook),
            smtp_relay_configured: self.config.is_relay_active(),
            relay_from: if self.config.enable_email_forwarding {
                self.config.default_relay_from()
            } else {
                String::new()
            },
            daily_relay_used,
            daily_relay_limit: if self.config.enable_email_forwarding {
                self.config.max_relay_emails_per_user_per_day
            } else {
                0
            },
        })
    }

    pub fn get_user_settings_raw(
        &self,
        user_id: &str,
    ) -> Result<(Option<String>, Option<String>), StoreError> {
        let conn = self.lock_conn();
        Ok(Self::load_user_defaults_conn(&conn, user_id)?)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_user_settings(
        &self,
        user_id: &str,
        default_email: Option<String>,
        clear_email: bool,
        default_webhook: Option<String>,
        clear_webhook: bool,
        now: i64,
    ) -> Result<UserSettingsView, StoreError> {
        let (view, _) = self.update_user_settings_tracking(
            user_id,
            default_email,
            clear_email,
            default_webhook,
            clear_webhook,
            now,
        )?;
        Ok(view)
    }

    /// Updates user settings and returns `(view, email_needing_verification)`, where
    /// `email_needing_verification` is `Some(email)` only when `default_forward_email`
    /// changed to a new canonical address that is not yet verified for `user_id`.
    pub fn update_user_settings_tracking(
        &self,
        user_id: &str,
        default_email: Option<String>,
        clear_email: bool,
        default_webhook: Option<String>,
        clear_webhook: bool,
        now: i64,
    ) -> Result<(UserSettingsView, Option<String>), StoreError> {
        let validated_email = match (clear_email, default_email) {
            (true, _) => Some(None),
            (false, Some(raw)) if !raw.trim().is_empty() => Some(Some(
                Self::validate_forward_email(&raw, &self.config.mail_domain)?,
            )),
            _ => None, // null/empty without clear_email = unchanged
        };

        let validated_webhook = match (clear_webhook, default_webhook) {
            (true, _) => Some(None),
            (false, Some(raw)) if !raw.trim().is_empty() => {
                Some(Some(Self::validate_discord_webhook(&raw)?))
            }
            _ => None, // null/empty without clear_webhook = unchanged!
        };

        let email_needing_verification = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;
            let (cur_email, cur_webhook) = Self::load_user_defaults_tx(&tx, user_id)?;
            let prev_canonical = cur_email.as_deref().map(Self::canonical_email);
            let next_email = validated_email.unwrap_or(cur_email);
            let next_webhook = validated_webhook.unwrap_or(cur_webhook);
            let next_canonical = next_email.as_deref().map(Self::canonical_email);

            tx.execute(
                "INSERT INTO user_settings (user_id, default_forward_email, default_forward_webhook, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(user_id) DO UPDATE SET
                   default_forward_email = excluded.default_forward_email,
                   default_forward_webhook = excluded.default_forward_webhook,
                   updated_at = excluded.updated_at",
                params![user_id, next_email, next_webhook, now],
            )?;

            let mut need_verify = None;
            let email_changed = next_canonical != prev_canonical;
            let mut reset_default_email_addrs = false;
            if clear_email {
                reset_default_email_addrs = true;
            } else if email_changed && let Some(ref e) = next_email {
                let verified = Self::is_email_verified_for_user_conn(&tx, user_id, e)?;
                if !verified {
                    reset_default_email_addrs = true;
                    need_verify = Some(e.clone());
                }
            }
            if reset_default_email_addrs {
                if self.config.auth.mode == crate::config::AuthMode::None
                    && user_id == self.config.auth.anonymous_user_id
                {
                    tx.execute(
                        "UPDATE addresses
                         SET forward_email_enabled = 0
                         WHERE (owner_id = ?1 OR (owner_id IS NULL AND lock_password_hash IS NOT NULL))
                           AND forward_email_override IS NULL",
                        params![user_id],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE addresses
                         SET forward_email_enabled = 0
                         WHERE owner_id = ?1 AND forward_email_override IS NULL",
                        params![user_id],
                    )?;
                }
            }

            tx.commit()?;
            need_verify
        };

        let view = self.get_user_settings(user_id, now)?;
        Ok((view, email_needing_verification))
    }

    // ---- Delivery Routing Snapshot (No Mutex Held Across Network I/O!) ----

    pub fn resolve_delivery_plan(
        &self,
        raw_local_part: &str,
        now: i64,
    ) -> Result<DeliveryPlan, StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;

        // Blackhole bounce traffic sent back to SMTP_RELAY_FROM if it lives on our domain
        if let Some(relay_lp) = self.config.relay_from_local_part_on_domain()
            && lp == relay_lp
        {
            return Ok(DeliveryPlan::Blackhole);
        }

        let (plan, to_unlink) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            // Blackhole mail sent to an actively tombstoned permanent address (or its +tag aliases)
            // so released addresses never leak into public catch-all during the 90-day cooldown.
            let plus_base = lp.split_once('+').map(|(b, _)| b).filter(|b| !b.is_empty());
            if Self::is_tombstoned_or_base_tx(&tx, &lp, now)? {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Ok(DeliveryPlan::Blackhole);
            }

            // Plus-addressing support: if `base+tag` has an owned base address, route to `base`
            let mut routed_lp = lp.clone();
            if let Some(base) = plus_base {
                to_unlink.extend(Self::purge_expired_lock_for_local_part(&tx, base, now)?);
                let base_owned: Option<String> = tx
                    .query_row(
                        "SELECT owner_id FROM addresses
                         WHERE local_part = ?1
                           AND owner_id IS NOT NULL
                           AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                        params![base, now],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                if base_owned.is_some() {
                    routed_lp = base.to_string();
                }
            }

            let addr_row: Option<ForwardPlanRow> = tx
                .query_row(
                    "SELECT owner_id, is_permanent, forward_email_enabled, forward_webhook_enabled,
                            forward_keep_copy, forward_email_override, forward_webhook_override,
                            lock_password_hash
                     FROM addresses
                     WHERE local_part = ?1",
                    params![routed_lp],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()?;

            let plan = match addr_row {
                Some((
                    owner_id,
                    is_perm_i,
                    fwd_email_i,
                    fwd_webhook_i,
                    fwd_keep_copy_i,
                    email_ov,
                    webhook_ov,
                    lock_hash,
                )) if owner_id.is_some() || lock_hash.is_some() => {
                    let is_permanent = is_perm_i != 0;
                    let mut forward_email_enabled =
                        fwd_email_i != 0 && self.config.enable_email_forwarding;
                    let forward_webhook_enabled =
                        fwd_webhook_i != 0 && self.config.enable_discord_forwarding;
                    let forward_keep_copy = fwd_keep_copy_i != 0;
                    let defaults_user = owner_id
                        .as_deref()
                        .unwrap_or(self.config.auth.anonymous_user_id.as_str());
                    let (def_email, def_webhook) = Self::load_user_defaults_tx(&tx, defaults_user)?;
                    let mut forward_email_target = if self.config.enable_email_forwarding {
                        email_ov.or(def_email)
                    } else {
                        None
                    };
                    if forward_email_enabled {
                        let verified = match forward_email_target.as_deref() {
                            Some(target) => {
                                Self::is_email_verified_for_user_conn(&tx, defaults_user, target)?
                            }
                            None => false,
                        };
                        if !verified {
                            forward_email_enabled = false;
                            forward_email_target = None;
                        }
                    }
                    let forward_webhook_target = if self.config.enable_discord_forwarding {
                        webhook_ov.or(def_webhook)
                    } else {
                        None
                    };
                    let no_store =
                        (forward_email_enabled || forward_webhook_enabled) && !forward_keep_copy;

                    DeliveryPlan::Deliver {
                        routed_local_part: routed_lp,
                        owner_id,
                        is_permanent,
                        no_store,
                        forward_email_enabled,
                        forward_email_target,
                        forward_webhook_enabled,
                        forward_webhook_target,
                    }
                }
                _ => DeliveryPlan::Deliver {
                    routed_local_part: routed_lp,
                    owner_id: None,
                    is_permanent: false,
                    no_store: false,
                    forward_email_enabled: false,
                    forward_email_target: None,
                    forward_webhook_enabled: false,
                    forward_webhook_target: None,
                },
            };

            tx.commit()?;
            (plan, to_unlink)
        };

        self.unlink_blobs(&to_unlink);
        Ok(plan)
    }

    pub fn record_forward_outcome(&self, local_part: &str, now: i64, error: Option<&str>) {
        let conn = self.lock_conn();
        let sanitized_err = error.map(|e| {
            let cleaned: String = e.chars().filter(|c| !c.is_control()).take(240).collect();
            cleaned
        });
        let _ = conn.execute(
            "UPDATE addresses
             SET last_forward_at = ?1, last_forward_error = ?2, last_activity_at = ?1
             WHERE local_part = ?3",
            params![now, sanitized_err, local_part],
        );
    }

    /// Atomically reserve 1 outbound relay email slot for `user_id` today.
    /// Returns `Ok(Some(day_key))` if reserved, `Ok(None)` if daily limit is already reached.
    pub fn reserve_relay_quota(&self, user_id: &str, now: i64) -> Result<Option<i64>, StoreError> {
        let limit = self.config.max_relay_emails_per_user_per_day as i64;
        if limit <= 0 {
            return Ok(None);
        }
        let day_key = Self::day_key(now);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO user_relay_usage (user_id, day_key, count)
             VALUES (?1, ?2, 0)
             ON CONFLICT(user_id, day_key) DO NOTHING",
            params![user_id, day_key],
        )?;
        let updated = tx.execute(
            "UPDATE user_relay_usage
             SET count = count + 1
             WHERE user_id = ?1 AND day_key = ?2 AND count < ?3",
            params![user_id, day_key, limit],
        )?;
        tx.commit()?;
        Ok((updated > 0).then_some(day_key))
    }

    /// Refund 1 reserved outbound relay email slot for the exact `day_key` that was charged.
    pub fn refund_relay_quota(&self, user_id: &str, day_key: i64) {
        let conn = self.lock_conn();
        let _ = conn.execute(
            "UPDATE user_relay_usage
             SET count = MAX(0, count - 1)
             WHERE user_id = ?1 AND day_key = ?2",
            params![user_id, day_key],
        );
    }

    // ---- Message Ingest ----

    #[cfg(test)]
    pub fn ingest_message(
        &self,
        local_part: &str,
        envelope_from: &str,
        envelope_to: &str,
        raw: &[u8],
        now: i64,
    ) -> Result<(String, Option<String>), StoreError> {
        let summary = mime::parse_summary(raw, envelope_from, envelope_to);
        self.ingest_parsed_message(local_part, envelope_from, envelope_to, raw, &summary, now)
    }

    pub fn ingest_parsed_message(
        &self,
        local_part: &str,
        envelope_from: &str,
        envelope_to: &str,
        raw: &[u8],
        summary: &ParsedSummary,
        now: i64,
    ) -> Result<(String, Option<String>), StoreError> {
        let lp = Self::normalize_local_part(local_part, &self.config.mail_domain)?;
        let msg_id = Uuid::now_v7().to_string();

        let pending_guard = self.track_pending_blob(&msg_id);
        let (final_path, disk_bytes) = self.write_blob_atomic(&msg_id, raw)?;
        let size_bytes = disk_bytes as i64;

        let db_result: Result<(Vec<String>, Option<String>), StoreError> = (|| {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            if Self::is_tombstoned_or_base_tx(&tx, &lp, now)? {
                return Err(StoreError::Tombstoned);
            }

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let addr_row: Option<(i64, Option<String>, i64)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;

            let (address_id, owner_id, is_permanent) = match addr_row {
                Some((id, owner_id, is_perm_i)) => {
                    tx.execute(
                        "UPDATE addresses SET last_activity_at = ?1 WHERE id = ?2",
                        params![now, id],
                    )?;
                    (id, owner_id, is_perm_i != 0)
                }
                None => {
                    tx.execute(
                        "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy)
                         VALUES (?1, NULL, NULL, ?2, ?2, NULL, 0, 0, 1)",
                        params![lp, now],
                    )?;
                    (tx.last_insert_rowid(), None, false)
                }
            };

            let is_owned = owner_id.is_some();
            let (unread_ttl, read_ttl) = if is_permanent {
                (
                    self.config.permanent_unread_ttl_secs,
                    self.config.permanent_read_ttl_secs,
                )
            } else {
                (self.config.unread_ttl_secs, self.config.read_ttl_secs)
            };

            let evicted =
                self.enforce_quotas_tx(&tx, address_id, &lp, is_owned, size_bytes as u64, now)?;
            to_unlink.extend(evicted);

            tx.execute(
                "INSERT INTO messages (
                    id, address_id, received_at, first_read_at, extended_until,
                    unread_ttl_secs, read_ttl_secs, size_bytes,
                    envelope_from, envelope_to, header_from, header_to,
                    subject, snippet, has_attachments
                 ) VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    msg_id,
                    address_id,
                    now,
                    unread_ttl,
                    read_ttl,
                    size_bytes,
                    envelope_from,
                    envelope_to,
                    summary.header_from,
                    summary.header_to,
                    summary.subject,
                    summary.snippet,
                    if summary.has_attachments { 1 } else { 0 },
                ],
            )?;

            tx.commit()?;
            Ok((to_unlink, owner_id))
        })();

        match db_result {
            Ok((to_unlink, owner_id)) => {
                drop(pending_guard);
                self.unlink_blobs(&to_unlink);
                Ok((msg_id, owner_id))
            }
            Err(e) => {
                let _ = fs::remove_file(&final_path);
                drop(pending_guard);
                Err(e)
            }
        }
    }

    fn enforce_quotas_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        address_id: i64,
        local_part: &str,
        is_owned: bool,
        incoming_bytes: u64,
        now: i64,
    ) -> Result<Vec<String>, StoreError> {
        let mut evicted = Vec::new();

        loop {
            let (addr_count, addr_bytes): (i64, i64) = tx.query_row(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0)
                 FROM messages
                 WHERE address_id = ?1 AND expires_at > ?2",
                params![address_id, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;

            let over_count = (addr_count as usize) >= self.config.max_messages_per_address;
            let over_bytes = (addr_bytes as u64).saturating_add(incoming_bytes)
                > self.config.max_bytes_per_address;
            if !over_count && !over_bytes {
                break;
            }

            let oldest: Option<String> = tx
                .query_row(
                    "SELECT id FROM messages WHERE address_id = ?1 ORDER BY expires_at ASC, received_at ASC LIMIT 1",
                    params![address_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(old_id) = oldest else {
                break;
            };
            tx.execute("DELETE FROM messages WHERE id = ?1", params![old_id])?;
            evicted.push(old_id);
        }

        if !evicted.is_empty() {
            tracing::warn!(
                local_part = %local_part,
                evicted_count = evicted.len(),
                "Evicted oldest messages within address due to per-address quota"
            );
        }

        // O(1) trigger-maintained counters instead of corpus-wide scans. The
        // counters include expired-but-not-yet-swept rows, which matches the
        // actual on-disk usage; the janitor removes those within a minute.
        let (total_count, total_bytes): (i64, i64) = tx.query_row(
            "SELECT msg_count, msg_bytes FROM storage_stats WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        if (total_bytes as u64).saturating_add(incoming_bytes) > self.config.max_total_bytes {
            return Err(StoreError::StorageFull);
        }

        if !is_owned
            && ((total_count as u64) >= self.config.max_unclaimed_messages as u64
                || (total_bytes as u64).saturating_add(incoming_bytes)
                    > self.config.max_unclaimed_bytes)
        {
            // The global counters cannot rule out an unclaimed-quota
            // violation (only near the unclaimed caps); run the exact scan.
            let (unclaimed_cnt, unclaimed_bytes): (i64, i64) = tx.query_row(
                "SELECT COUNT(m.id), COALESCE(SUM(m.size_bytes), 0)
                 FROM messages m
                 JOIN addresses a ON a.id = m.address_id
                 WHERE a.owner_id IS NULL AND m.expires_at > ?1",
                params![now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if (unclaimed_cnt as usize) >= self.config.max_unclaimed_messages
                || (unclaimed_bytes as u64).saturating_add(incoming_bytes)
                    > self.config.max_unclaimed_bytes
            {
                return Err(StoreError::StorageFull);
            }
        }

        Ok(evicted)
    }

    // ---- Permanent & Temporary Address Management ----

    #[allow(clippy::too_many_arguments)]
    fn build_address_view(
        &self,
        local_part: String,
        is_permanent: bool,
        locked: bool,
        owned_by_me: bool,
        owner_name: Option<String>,
        created_at: i64,
        locked_until: Option<i64>,
        extensions: i64,
        message_count: i64,
        unread_count: i64,
        forward_email_enabled: bool,
        forward_webhook_enabled: bool,
        forward_keep_copy: bool,
        forward_email_override: Option<String>,
        forward_webhook_override: Option<String>,
        user_default_email: Option<&str>,
        user_default_webhook: Option<&str>,
        effective_email_verified: bool,
        last_forward_at: Option<i64>,
        last_forward_error: Option<String>,
    ) -> AddressView {
        let email_feature = self.config.enable_email_forwarding;
        let discord_feature = self.config.enable_discord_forwarding;
        let any_feature = self.config.any_forwarding_enabled();

        let email_override = if owned_by_me && email_feature {
            forward_email_override
        } else {
            None
        };
        let effective_email = if owned_by_me && email_feature {
            email_override
                .clone()
                .or_else(|| user_default_email.map(str::to_string))
        } else {
            None
        };
        let eff_email_verified =
            owned_by_me && email_feature && effective_email.is_some() && effective_email_verified;

        let effective_webhook_raw = if owned_by_me && discord_feature {
            forward_webhook_override.as_deref().or(user_default_webhook)
        } else {
            None
        };
        let webhook_override_masked = if owned_by_me && discord_feature {
            forward_webhook_override
                .as_deref()
                .map(Self::mask_discord_webhook)
        } else {
            None
        };
        let effective_webhook_masked = effective_webhook_raw.map(Self::mask_discord_webhook);

        AddressView {
            email: self.format_email(&local_part),
            local_part,
            is_permanent,
            locked,
            owned_by_me,
            owner_name: if locked || is_permanent {
                owner_name
            } else {
                None
            },
            created_at,
            locked_until: if is_permanent {
                None
            } else if locked {
                locked_until
            } else {
                None
            },
            extensions,
            message_count,
            unread_count,
            forward_email_enabled: owned_by_me
                && email_feature
                && forward_email_enabled
                && eff_email_verified,
            forward_webhook_enabled: owned_by_me && discord_feature && forward_webhook_enabled,
            forward_keep_copy: owned_by_me && any_feature && forward_keep_copy,
            forward_email_override: email_override,
            forward_webhook_override_set: owned_by_me
                && discord_feature
                && forward_webhook_override.is_some(),
            forward_webhook_override_masked: webhook_override_masked,
            effective_forward_email: effective_email,
            effective_forward_email_verified: eff_email_verified,
            effective_forward_webhook_set: effective_webhook_raw.is_some(),
            effective_forward_webhook_masked: effective_webhook_masked,
            last_forward_at: if owned_by_me && any_feature {
                last_forward_at
            } else {
                None
            },
            last_forward_error: if owned_by_me && any_feature {
                last_forward_error
            } else {
                None
            },
        }
    }

    fn check_permanent_limit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        user_id: &str,
    ) -> Result<(), StoreError> {
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM addresses WHERE owner_id = ?1 AND is_permanent = 1",
            params![user_id],
            |row| row.get(0),
        )?;
        if (count as usize) >= self.config.max_permanent_per_user {
            return Err(StoreError::PermanentLimitReached);
        }
        Ok(())
    }

    fn check_user_lock_limit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        user_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let count: i64 = if self.config.auth.mode == crate::config::AuthMode::None {
            tx.query_row(
                "SELECT COUNT(*) FROM addresses
                 WHERE owner_id IS NULL AND is_permanent = 0
                   AND lock_password_hash IS NOT NULL
                   AND locked_until IS NOT NULL AND locked_until > ?1",
                params![now],
                |row| row.get(0),
            )?
        } else {
            tx.query_row(
                "SELECT COUNT(*) FROM addresses
                 WHERE owner_id = ?1 AND is_permanent = 0
                   AND locked_until IS NOT NULL AND locked_until > ?2",
                params![user_id, now],
                |row| row.get(0),
            )?
        };
        if (count as usize) >= self.config.max_locks_per_user {
            return Err(StoreError::LockLimitReached);
        }
        Ok(())
    }

    pub fn create_permanent_address(
        &self,
        user_id: &str,
        user_name: &str,
        custom_local_part: Option<&str>,
        format: &str,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        if !self.config.permanent_slots_enabled() {
            return Err(StoreError::PermanentDisabled);
        }
        let (lp, to_unlink) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            self.check_permanent_limit_tx(&tx, user_id)?;

            let lp = if let Some(raw) = custom_local_part.filter(|s| !s.trim().is_empty()) {
                let normalized = Self::normalize_local_part(raw, &self.config.mail_domain)?;
                if normalized.contains('+') {
                    return Err(StoreError::InvalidLocalPart(
                        "Permanent addresses cannot contain '+' (use base+tag automatically once created)".to_string(),
                    ));
                }
                if self.is_reserved_local_part(&normalized) {
                    return Err(StoreError::ReservedLocalPart(normalized));
                }
                normalized
            } else {
                let mut chosen = None;
                for _ in 0..16 {
                    let candidate = match format {
                        "short" => random_short_id(8),
                        _ => Uuid::new_v4().to_string(),
                    };
                    let exists: Option<i64> = tx
                        .query_row(
                            "SELECT id FROM addresses WHERE local_part = ?1",
                            params![candidate],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let tombstoned: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM tombstones WHERE local_part = ?1 AND expires_at > ?2",
                            params![candidate, now],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if exists.is_none() && tombstoned.is_none() {
                        chosen = Some(candidate);
                        break;
                    }
                }
                chosen.ok_or_else(|| {
                    StoreError::InvalidLocalPart("Failed to generate unique address".to_string())
                })?
            };

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;
            Self::check_tombstone_tx(&tx, &lp, user_id, now)?;

            let existing: Option<(i64, Option<String>, i64)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;

            match existing {
                Some((_, Some(ref owner), _)) if owner != user_id => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
                Some((id, Some(_), is_perm_i)) => {
                    if is_perm_i == 0 {
                        tx.execute(
                            "UPDATE addresses
                             SET is_permanent = 1,
                                 locked_until = NULL,
                                 owner_name = ?1,
                                 last_activity_at = ?2,
                                 forward_keep_copy = CASE
                                     WHEN forward_email_enabled = 0 AND forward_webhook_enabled = 0 THEN 0
                                     ELSE forward_keep_copy
                                 END
                             WHERE id = ?3",
                            params![user_name, now, id],
                        )?;
                        // Bump existing messages to permanent 7d/24h TTLs
                        tx.execute(
                            "UPDATE messages
                             SET unread_ttl_secs = ?1, read_ttl_secs = ?2
                             WHERE address_id = ?3 AND expires_at > ?4",
                            params![
                                self.config.permanent_unread_ttl_secs,
                                self.config.permanent_read_ttl_secs,
                                id,
                                now
                            ],
                        )?;
                    }
                }
                Some((id, None, _)) => {
                    tx.execute(
                        "UPDATE addresses
                         SET owner_id = ?1, owner_name = ?2, is_permanent = 1, locked_until = NULL,
                             forward_keep_copy = 0, last_activity_at = ?3
                         WHERE id = ?4 AND owner_id IS NULL",
                        params![user_id, user_name, now, id],
                    )?;
                    tx.execute(
                        "UPDATE messages
                         SET unread_ttl_secs = ?1, read_ttl_secs = ?2
                         WHERE address_id = ?3 AND expires_at > ?4",
                        params![
                            self.config.permanent_unread_ttl_secs,
                            self.config.permanent_read_ttl_secs,
                            id,
                            now
                        ],
                    )?;
                }
                None => {
                    tx.execute(
                        "INSERT INTO addresses (
                            local_part, owner_id, owner_name, created_at, last_activity_at,
                            locked_until, extensions, is_permanent, forward_keep_copy
                         ) VALUES (?1, ?2, ?3, ?4, ?4, NULL, 0, 1, 0)",
                        params![lp, user_id, user_name, now],
                    )?;
                }
            }

            tx.commit()?;
            (lp, to_unlink)
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox(user_id, &lp, now)?;
        Ok(view)
    }

    pub fn promote_to_permanent(
        &self,
        user_id: &str,
        user_name: &str,
        raw_local_part: &str,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        if !self.config.permanent_slots_enabled() {
            return Err(StoreError::PermanentDisabled);
        }
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if lp.contains('+') {
            return Err(StoreError::InvalidLocalPart(
                "Permanent addresses cannot contain '+'".to_string(),
            ));
        }
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;
            Self::check_tombstone_tx(&tx, &lp, user_id, now)?;

            let row: Option<(i64, Option<String>, i64)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;

            let Some((id, owner_id, is_perm_i)) = row else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            };

            if owner_id.as_deref() != Some(user_id) {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::LockedByOther);
            }

            if is_perm_i == 0 {
                self.check_permanent_limit_tx(&tx, user_id)?;
                tx.execute(
                    "UPDATE addresses
                     SET is_permanent = 1,
                         locked_until = NULL,
                         owner_name = ?1,
                         last_activity_at = ?2,
                         forward_keep_copy = CASE
                             WHEN forward_email_enabled = 0 AND forward_webhook_enabled = 0 THEN 0
                             ELSE forward_keep_copy
                         END
                     WHERE id = ?3",
                    params![user_name, now, id],
                )?;
                tx.execute(
                    "UPDATE messages
                     SET unread_ttl_secs = ?1, read_ttl_secs = ?2
                     WHERE address_id = ?3 AND expires_at > ?4",
                    params![
                        self.config.permanent_unread_ttl_secs,
                        self.config.permanent_read_ttl_secs,
                        id,
                        now
                    ],
                )?;
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox(user_id, &lp, now)?;
        Ok(view)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_address_forwarding(
        &self,
        user_id: &str,
        raw_local_part: &str,
        patch: ForwardingPatch,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let (view, _) =
            self.update_address_forwarding_tracking(user_id, raw_local_part, patch, password, now)?;
        Ok(view)
    }

    /// Updates per-address forwarding settings and returns `(view, email_needing_verification)`
    /// where `email_needing_verification` is `Some(email)` only when `forward_email_override`
    /// changed to a new canonical address that is not yet verified for `user_id`.
    pub fn update_address_forwarding_tracking(
        &self,
        user_id: &str,
        raw_local_part: &str,
        patch: ForwardingPatch,
        password: Option<&str>,
        now: i64,
    ) -> Result<(AddressView, Option<String>), StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;

        let validated_email_ov = match (patch.clear_email_override, patch.forward_email_override) {
            (true, _) => Some(None),
            (false, Some(raw)) if !raw.trim().is_empty() => Some(Some(
                Self::validate_forward_email(&raw, &self.config.mail_domain)?,
            )),
            _ => None, // null/empty without clear_email_override => unchanged
        };

        let validated_webhook_ov =
            match (patch.clear_webhook_override, patch.forward_webhook_override) {
                (true, _) => Some(None),
                (false, Some(raw)) if !raw.trim().is_empty() => {
                    Some(Some(Self::validate_discord_webhook(&raw)?))
                }
                _ => None, // null/empty without clear_webhook_override => unchanged
            };

        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let (to_unlink, email_needing_verification) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let row: Option<ForwardSettingsRow> = tx
                .query_row(
                    "SELECT id, owner_id, forward_email_enabled, forward_webhook_enabled,
                            forward_keep_copy, forward_email_override, forward_webhook_override,
                            lock_password_hash
                     FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                id,
                owner_id,
                cur_email_en_i,
                cur_webhook_en_i,
                cur_keep_copy_i,
                cur_email_ov,
                cur_webhook_ov,
                lock_hash,
            )) = row
            else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            };

            if let Some(hash) = lock_hash.as_deref() {
                if verified_hash.as_deref() != Some(hash) {
                    self.check_password_gate(hash, password)?;
                }
            } else if owner_id.as_deref() != Some(user_id) {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::LockedByOther);
            }

            let cur_email_en = cur_email_en_i != 0;
            let cur_webhook_en = cur_webhook_en_i != 0;
            let prev_ov_canonical = cur_email_ov.as_deref().map(Self::canonical_email);

            let next_keep_copy = patch.forward_keep_copy.unwrap_or(cur_keep_copy_i != 0);
            let next_email_ov = validated_email_ov.unwrap_or(cur_email_ov);
            let next_webhook_ov = validated_webhook_ov.unwrap_or(cur_webhook_ov);
            let next_ov_canonical = next_email_ov.as_deref().map(Self::canonical_email);
            let email_ov_changed = next_ov_canonical != prev_ov_canonical;

            let (def_email, def_webhook) = Self::load_user_defaults_tx(&tx, user_id)?;
            let eff_email = next_email_ov.as_deref().or(def_email.as_deref());
            let eff_webhook = next_webhook_ov.as_deref().or(def_webhook.as_deref());

            let eff_email_verified = match eff_email {
                Some(e) => Self::is_email_verified_for_user_conn(&tx, user_id, e)?,
                None => false,
            };

            let mut next_email_en = patch.forward_email_enabled.unwrap_or(cur_email_en);
            let mut next_webhook_en = patch.forward_webhook_enabled.unwrap_or(cur_webhook_en);

            // Only validate/enforce email toggle when email forwarding is enabled in config
            // (preserving untouched column when feature is disabled).
            if self.config.enable_email_forwarding && next_email_en {
                if eff_email.is_none() {
                    if patch.forward_email_enabled == Some(true) && !patch.clear_email_override {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::InvalidTarget(
                            "Set a default forwarding email (in Settings) or an override email first"
                                .to_string(),
                        ));
                    }
                    next_email_en = false;
                } else if !eff_email_verified {
                    if email_ov_changed || patch.clear_email_override {
                        // Saving or clearing an override to an unverified target auto-pauses
                        // email forwarding rather than rejecting the override edit.
                        next_email_en = false;
                    } else {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::EmailNotVerified);
                    }
                }
            }

            if self.config.enable_discord_forwarding && next_webhook_en && eff_webhook.is_none() {
                if patch.forward_webhook_enabled == Some(true) && !patch.clear_webhook_override {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::InvalidTarget(
                        "Set a default Discord webhook (in Settings) or an override webhook first"
                            .to_string(),
                    ));
                }
                next_webhook_en = false;
            }

            let mut need_verify = None;
            if self.config.enable_email_forwarding
                && email_ov_changed
                && let Some(ref new_ov) = next_email_ov
                && !Self::is_email_verified_for_user_conn(&tx, user_id, new_ov)?
            {
                need_verify = Some(new_ov.clone());
            }

            tx.execute(
                "UPDATE addresses
                 SET forward_email_enabled = ?1,
                     forward_webhook_enabled = ?2,
                     forward_keep_copy = ?3,
                     forward_email_override = ?4,
                     forward_webhook_override = ?5,
                     last_forward_error = NULL,
                     last_activity_at = ?6
                 WHERE id = ?7",
                params![
                    if next_email_en { 1 } else { 0 },
                    if next_webhook_en { 1 } else { 0 },
                    if next_keep_copy { 1 } else { 0 },
                    next_email_ov,
                    next_webhook_ov,
                    now,
                    id,
                ],
            )?;

            tx.commit()?;
            (to_unlink, need_verify)
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok((view, email_needing_verification))
    }

    pub fn generate_address(
        &self,
        user_id: &str,
        user_name: &str,
        format: &str,
        lock_immediately: bool,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let password_hash = if lock_immediately
            && self.config.auth.mode == crate::config::AuthMode::None
        {
            let pw = password.ok_or(StoreError::PasswordRequired)?;
            let len = pw.chars().count();
            if !(MIN_LOCK_PASSWORD_CHARS..=MAX_LOCK_PASSWORD_CHARS).contains(&len) {
                return Err(StoreError::InvalidLocalPart(format!(
                    "password must be {MIN_LOCK_PASSWORD_CHARS}-{MAX_LOCK_PASSWORD_CHARS} characters"
                )));
            }
            Some(self.hash_lock_password(pw)?)
        } else {
            None
        };
        let lp = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            if lock_immediately {
                self.check_user_lock_limit_tx(&tx, user_id, now)?;
            }

            let mut chosen = None;
            for _ in 0..16 {
                let candidate = match format {
                    "short" => random_short_id(8),
                    _ => Uuid::new_v4().to_string(),
                };
                let exists: Option<i64> = tx
                    .query_row(
                        "SELECT id FROM addresses WHERE local_part = ?1",
                        params![candidate],
                        |row| row.get(0),
                    )
                    .optional()?;
                let tombstoned: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM tombstones WHERE local_part = ?1 AND expires_at > ?2",
                        params![candidate, now],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_none() && tombstoned.is_none() {
                    chosen = Some(candidate);
                    break;
                }
            }
            let local_part = chosen.ok_or_else(|| {
                StoreError::InvalidLocalPart("Failed to generate unique address".to_string())
            })?;

            let lock_until =
                (now + self.config.lock_duration_secs).min(now + self.config.max_lock_horizon_secs);
            let (owner_id, owner_name, locked_until) = if lock_immediately {
                if self.config.auth.mode == crate::config::AuthMode::None {
                    (None, None, Some(lock_until))
                } else {
                    (Some(user_id), Some(user_name), Some(lock_until))
                }
            } else {
                (None, None, None)
            };

            tx.execute(
                "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy, lock_password_hash)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5, 0, 0, 1, ?6)",
                params![local_part, owner_id, owner_name, now, locked_until, password_hash],
            )?;

            tx.commit()?;
            local_part
        };

        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok(view)
    }

    pub fn list_user_addresses(
        &self,
        user_id: &str,
        now: i64,
    ) -> Result<(Vec<AddressView>, Vec<AddressView>), StoreError> {
        let conn = self.lock_conn();
        let (def_email, def_webhook) = Self::load_user_defaults_conn(&conn, user_id)?;
        let verified_emails = if self.config.enable_email_forwarding {
            Self::load_verified_emails_conn(&conn, user_id)?
        } else {
            HashSet::new()
        };

        // AUTH_MODE=none password locks keep owner_id NULL; the anonymous
        // identity sees every locked address (each stays password-gated).
        let owner_filter = if self.config.auth.mode == crate::config::AuthMode::None {
            "a.owner_id IS NULL"
        } else {
            "a.owner_id = ?1"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT
                a.local_part,
                a.is_permanent,
                a.owner_name,
                a.created_at,
                a.locked_until,
                a.extensions,
                a.forward_email_enabled,
                a.forward_webhook_enabled,
                a.forward_keep_copy,
                a.forward_email_override,
                a.forward_webhook_override,
                a.last_forward_at,
                a.last_forward_error,
                (SELECT COUNT(*) FROM messages m WHERE m.address_id = a.id AND m.expires_at > ?2) AS msg_count,
                (SELECT COUNT(*) FROM messages m WHERE m.address_id = a.id AND m.expires_at > ?2 AND m.first_read_at IS NULL) AS unread_count
             FROM addresses a
             WHERE {owner_filter}
               AND (a.is_permanent = 1 OR (a.locked_until IS NOT NULL AND a.locked_until > ?2))
             ORDER BY a.is_permanent DESC, a.created_at ASC"
        ))?;

        let mut permanent = Vec::new();
        let mut locked = Vec::new();

        let rows = stmt.query_map(params![user_id, now], |row| {
            let lp: String = row.get(0)?;
            let is_perm = row.get::<_, i64>(1)? != 0;
            let owner_name: Option<String> = row.get(2)?;
            let created_at: i64 = row.get(3)?;
            let locked_until: Option<i64> = row.get(4)?;
            let extensions: i64 = row.get(5)?;
            let fwd_email = row.get::<_, i64>(6)? != 0;
            let fwd_webhook = row.get::<_, i64>(7)? != 0;
            let fwd_keep_copy = row.get::<_, i64>(8)? != 0;
            let email_ov: Option<String> = row.get(9)?;
            let webhook_ov: Option<String> = row.get(10)?;
            let last_fwd_at: Option<i64> = row.get(11)?;
            let last_fwd_err: Option<String> = row.get(12)?;
            let msg_count: i64 = row.get(13)?;
            let unread_count: i64 = row.get(14)?;
            let eff_email_verified = email_ov
                .as_deref()
                .or(def_email.as_deref())
                .is_some_and(|e| verified_emails.contains(&Self::canonical_email(e)));
            Ok(self.build_address_view(
                lp,
                is_perm,
                !is_perm,
                true,
                owner_name,
                created_at,
                locked_until,
                extensions,
                msg_count,
                unread_count,
                fwd_email,
                fwd_webhook,
                fwd_keep_copy,
                email_ov,
                webhook_ov,
                def_email.as_deref(),
                def_webhook.as_deref(),
                eff_email_verified,
                last_fwd_at,
                last_fwd_err,
            ))
        })?;

        for item in rows {
            let view = item?;
            if view.is_permanent {
                permanent.push(view);
            } else {
                locked.push(view);
            }
        }
        Ok((permanent, locked))
    }

    #[cfg(test)]
    pub fn list_locked_addresses(
        &self,
        user_id: &str,
        now: i64,
    ) -> Result<Vec<AddressView>, StoreError> {
        let (_, locked) = self.list_user_addresses(user_id, now)?;
        Ok(locked)
    }

    pub fn get_inbox(
        &self,
        user_id: &str,
        raw_local_part: &str,
        now: i64,
    ) -> Result<(AddressView, Vec<MessageSummary>), StoreError> {
        self.get_inbox_with_password(user_id, raw_local_part, None, now)
    }

    /// `password` unlocks addresses locked with a password (AUTH_MODE=none).
    pub fn get_inbox_with_password(
        &self,
        user_id: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(AddressView, Vec<MessageSummary>), StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let (view, messages, to_unlink) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            // Plus-addressing lookup: if `base+tag` has an owned base, route to `base`
            // for its owner and deny foreign users with LockedByOther.
            let mut lookup_lp = lp.clone();
            if let Some((base, _tag)) = lp.split_once('+')
                && !base.is_empty()
            {
                to_unlink.extend(Self::purge_expired_lock_for_local_part(&tx, base, now)?);
                let base_owner: Option<String> = tx
                        .query_row(
                            "SELECT owner_id FROM addresses
                             WHERE local_part = ?1
                               AND owner_id IS NOT NULL
                               AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                            params![base, now],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                if let Some(owner) = base_owner {
                    if owner != user_id {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                    lookup_lp = base.to_string();
                }
            }

            let addr_row: Option<InboxAddressRow> = tx
                .query_row(
                    "SELECT id, owner_id, owner_name, created_at, locked_until, extensions,
                            is_permanent, forward_email_enabled, forward_webhook_enabled,
                            forward_keep_copy, forward_email_override, forward_webhook_override,
                            last_forward_at, last_forward_error, lock_password_hash
                     FROM addresses
                     WHERE local_part = ?1",
                    params![lookup_lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                            row.get(8)?,
                            row.get(9)?,
                            row.get(10)?,
                            row.get(11)?,
                            row.get(12)?,
                            row.get(13)?,
                            row.get(14)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                addr_id,
                owner_id,
                owner_name,
                created_at,
                locked_until,
                extensions,
                is_perm_i,
                fwd_email_i,
                fwd_webhook_i,
                fwd_keep_copy_i,
                email_ov,
                webhook_ov,
                last_fwd_at,
                last_fwd_err,
                lock_hash,
            )) = addr_row
            else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Ok((
                    self.build_address_view(
                        lookup_lp, false, false, false, None, now, None, 0, 0, 0, false, false,
                        false, None, None, None, None, false, None, None,
                    ),
                    Vec::new(),
                ));
            };

            let is_permanent = is_perm_i != 0;
            let is_locked = !is_permanent && locked_until.is_some_and(|t| t > now);
            let is_private = is_permanent || is_locked || owner_id.is_some() || lock_hash.is_some();
            let owned_by_me = owner_id.as_deref() == Some(user_id);

            if is_private && !owned_by_me {
                if let Some(hash) = lock_hash.as_deref() {
                    if verified_hash.as_deref() != Some(hash) {
                        self.check_password_gate(hash, password)?;
                    }
                } else {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
            }

            let manageable = owned_by_me || lock_hash.is_some();
            let (def_email, def_webhook) = if manageable {
                Self::load_user_defaults_tx(&tx, user_id)?
            } else {
                (None, None)
            };

            let mut stmt = tx.prepare(
                "SELECT id, envelope_from, header_from, header_to, subject, snippet,
                        size_bytes, has_attachments, received_at, first_read_at, expires_at, unread_ttl_secs
                 FROM messages
                 WHERE address_id = ?1 AND expires_at > ?2
                 ORDER BY received_at DESC",
            )?;

            let messages: Vec<MessageSummary> = stmt
                .query_map(params![addr_id, now], |row| {
                    Ok(MessageSummary {
                        id: row.get(0)?,
                        local_part: lookup_lp.clone(),
                        envelope_from: row.get(1)?,
                        header_from: row.get(2)?,
                        header_to: row.get(3)?,
                        subject: row.get(4)?,
                        snippet: row.get(5)?,
                        size_bytes: row.get(6)?,
                        has_attachments: row.get::<_, i64>(7)? != 0,
                        received_at: row.get(8)?,
                        first_read_at: row.get(9)?,
                        expires_at: row.get(10)?,
                        unread_ttl_secs: row.get(11)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let unread_count = messages
                .iter()
                .filter(|m| m.first_read_at.is_none())
                .count() as i64;
            let eff_email_verified = if manageable && self.config.enable_email_forwarding {
                match email_ov.as_deref().or(def_email.as_deref()) {
                    Some(e) => Self::is_email_verified_for_user_conn(&tx, user_id, e)?,
                    None => false,
                }
            } else {
                false
            };
            let view = self.build_address_view(
                lookup_lp,
                is_permanent,
                is_locked,
                manageable,
                owner_name,
                created_at,
                locked_until,
                extensions,
                messages.len() as i64,
                unread_count,
                fwd_email_i != 0,
                fwd_webhook_i != 0,
                fwd_keep_copy_i != 0,
                email_ov,
                webhook_ov,
                def_email.as_deref(),
                def_webhook.as_deref(),
                eff_email_verified,
                last_fwd_at,
                last_fwd_err,
            );

            tx.commit()?;
            (view, messages, to_unlink)
        };

        self.unlink_blobs(&to_unlink);
        Ok((view, messages))
    }

    pub fn lock_address(
        &self,
        user_id: &str,
        user_name: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }
        let plus_base = lp.split_once('+').map(|(b, _)| b).filter(|b| !b.is_empty());
        if let Some(base) = plus_base
            && self.is_reserved_local_part(base)
        {
            return Err(StoreError::ReservedLocalPart(base.to_string()));
        }
        // In unauthenticated mode a lock is a password lock: owner_id stays NULL
        // and access is gated by the argon2 hash stored on the address.
        let password_lock = if self.config.auth.mode == crate::config::AuthMode::None {
            let pw = password.ok_or(StoreError::PasswordRequired)?;
            let len = pw.chars().count();
            if !(MIN_LOCK_PASSWORD_CHARS..=MAX_LOCK_PASSWORD_CHARS).contains(&len) {
                return Err(StoreError::InvalidLocalPart(format!(
                    "password must be {MIN_LOCK_PASSWORD_CHARS}-{MAX_LOCK_PASSWORD_CHARS} characters"
                )));
            }
            Some(self.hash_lock_password(pw)?)
        } else {
            None
        };

        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;
            Self::check_tombstone_tx(&tx, &lp, user_id, now)?;

            // Prevent locking `base+tag` when `base` is tombstoned or owned by another user.
            if let Some(base) = plus_base {
                to_unlink.extend(Self::purge_expired_lock_for_local_part(&tx, base, now)?);
                Self::check_base_tombstone_readonly_tx(&tx, base, user_id, now)?;
                let base_owner: Option<String> = tx
                    .query_row(
                        "SELECT owner_id FROM addresses
                         WHERE local_part = ?1
                           AND owner_id IS NOT NULL
                           AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                        params![base, now],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(owner) = base_owner
                    && owner != user_id
                {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
            }

            let existing: Option<LockStateRow> = tx
                .query_row(
                    "SELECT id, owner_id, locked_until, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let max_allowed = now + self.config.max_lock_horizon_secs;
            let lock_until = (now + self.config.lock_duration_secs).min(max_allowed);

            match existing {
                Some((_, Some(ref owner), _, _, _)) if owner != user_id => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
                Some((_, Some(_), _, is_perm, _)) if is_perm != 0 => {
                    // Already permanent for this user; no-op
                }
                Some((id, Some(_), existing_until, _, _)) => {
                    let target = existing_until
                        .unwrap_or(now)
                        .max(lock_until)
                        .min(max_allowed);
                    tx.execute(
                        "UPDATE addresses SET owner_name = ?1, locked_until = ?2, last_activity_at = ?3 WHERE id = ?4",
                        params![user_name, target, now, id],
                    )?;
                }
                Some((id, None, _, _, Some(hash))) => {
                    if verified_hash.as_deref() != Some(hash.as_str()) {
                        self.check_password_gate(&hash, password)?;
                    }
                    let target = lock_until.min(max_allowed);
                    tx.execute(
                        "UPDATE addresses SET locked_until = ?1, last_activity_at = ?2 WHERE id = ?3",
                        params![target, now, id],
                    )?;
                }
                Some((id, None, existing_until, _, None)) if password_lock.is_some() => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    let target = existing_until
                        .unwrap_or(now)
                        .max(lock_until)
                        .min(max_allowed);
                    tx.execute(
                        "UPDATE addresses
                         SET locked_until = ?1, lock_password_hash = ?2, forward_keep_copy = 1, last_activity_at = ?3
                         WHERE id = ?4 AND owner_id IS NULL AND lock_password_hash IS NULL",
                        params![target, password_lock, now, id],
                    )?;
                }
                Some((id, None, _existing_until, _, None)) => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    let updated = tx.execute(
                        "UPDATE addresses
                         SET owner_id = ?1, owner_name = ?2, locked_until = ?3, forward_keep_copy = 1, last_activity_at = ?4
                         WHERE id = ?5 AND owner_id IS NULL",
                        params![user_id, user_name, lock_until, now, id],
                    )?;
                    if updated == 0 {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                }
                None if password_lock.is_some() => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    tx.execute(
                        "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy, lock_password_hash)
                         VALUES (?1, NULL, NULL, ?2, ?2, ?3, 0, 0, 1, ?4)",
                        params![lp, now, lock_until, password_lock],
                    )?;
                }
                None => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    tx.execute(
                        "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy)
                         VALUES (?1, ?2, ?3, ?4, ?4, ?5, 0, 0, 1)",
                        params![lp, user_id, user_name, now, lock_until],
                    )?;
                }
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok(view)
    }

    pub fn extend_lock(
        &self,
        user_id: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let row: Option<LockStateRow> = tx
                .query_row(
                    "SELECT id, owner_id, locked_until, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let Some((id, owner_id, locked_until, is_perm, lock_hash)) = row else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            };

            match (owner_id.as_deref(), lock_hash.as_deref()) {
                (Some(owner), _) if owner == user_id => {
                    if is_perm == 0 {
                        let max_allowed = now + self.config.max_lock_horizon_secs;
                        let target = (now + self.config.lock_duration_secs).min(max_allowed);
                        let new_until = locked_until.unwrap_or(now).max(target).min(max_allowed);
                        tx.execute(
                            "UPDATE addresses
                             SET locked_until = ?1, extensions = extensions + 1, last_activity_at = ?2
                             WHERE id = ?3",
                            params![new_until, now, id],
                        )?;
                    }
                }
                (Some(_), _) => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
                (None, Some(hash)) => {
                    if verified_hash.as_deref() != Some(hash) {
                        self.check_password_gate(hash, password)?;
                    }
                    let max_allowed = now + self.config.max_lock_horizon_secs;
                    let target = (now + self.config.lock_duration_secs).min(max_allowed);
                    let new_until = locked_until.unwrap_or(now).max(target).min(max_allowed);
                    tx.execute(
                        "UPDATE addresses
                         SET locked_until = ?1, extensions = extensions + 1, last_activity_at = ?2
                         WHERE id = ?3",
                        params![new_until, now, id],
                    )?;
                }
                (None, None) => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::NotFound);
                }
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok(view)
    }

    pub fn delete_address(
        &self,
        user_id: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if self.is_reserved_local_part(&lp)
            || lp
                .split_once('+')
                .is_some_and(|(base, _)| !base.is_empty() && self.is_reserved_local_part(base))
        {
            return Err(StoreError::ReservedLocalPart(lp));
        }

        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let row: Option<(i64, Option<String>, i64, Option<String>)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                        ))
                    },
                )
                .optional()?;

            if let Some((addr_id, owner_id, is_perm_i, lock_hash)) = row {
                match (owner_id.as_deref(), lock_hash.as_deref()) {
                    (Some(owner), _) if owner == user_id => {}
                    (Some(_), _) => {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                    (None, Some(hash)) => {
                        if verified_hash.as_deref() != Some(hash) {
                            self.check_password_gate(hash, password)?;
                        }
                    }
                    (None, None) => {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::OwnerRequired);
                    }
                }
                let mut stmt = tx.prepare("SELECT id FROM messages WHERE address_id = ?1")?;
                let ids: Vec<String> = stmt
                    .query_map(params![addr_id], |row| row.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                to_unlink.extend(ids);
                tx.execute("DELETE FROM addresses WHERE id = ?1", params![addr_id])?;

                // Tombstone released permanent addresses (90d cooldown against re-claim hijacking)
                if is_perm_i != 0
                    && self.config.tombstone_ttl_secs > 0
                    && let Some(owner) = owner_id
                {
                    tx.execute(
                            "INSERT INTO tombstones (local_part, former_owner_id, released_at, expires_at)
                             VALUES (?1, ?2, ?3, ?4)
                             ON CONFLICT(local_part) DO UPDATE SET
                               former_owner_id = excluded.former_owner_id,
                               released_at = excluded.released_at,
                               expires_at = excluded.expires_at",
                            params![lp, owner, now, now + self.config.tombstone_ttl_secs],
                        )?;
                }
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        Ok(())
    }

    // ---- Reading, Extending, Downloading & Deleting Messages ----

    pub fn read_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<MessageDetail, StoreError> {
        let blob_path = self.blob_path_checked(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, Some(now))?;

        let meta = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let row: Option<MessageMetaRow> = tx
                .query_row(
                    "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent,
                            m.envelope_from, m.envelope_to, m.size_bytes, m.received_at, m.unread_ttl_secs,
                            a.lock_password_hash
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE m.id = ?1 AND m.expires_at > ?2",
                    params![msg_id, now],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                            r.get(9)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                local_part,
                owner_id,
                locked_until,
                is_perm_i,
                env_from,
                env_to,
                size_bytes,
                received_at,
                unread_ttl_secs,
                lock_hash,
            )) = row
            else {
                tx.commit()?;
                return Err(StoreError::NotFound);
            };

            let is_permanent = is_perm_i != 0;
            if is_permanent {
                if owner_id.as_deref() != Some(user_id) {
                    tx.commit()?;
                    return Err(StoreError::LockedByOther);
                }
            } else if let Some(hash) = lock_hash.as_deref() {
                if verified_hash.as_deref() != Some(hash) {
                    self.check_password_gate(hash, password)?;
                }
            } else if let Some(until) = locked_until {
                if until <= now {
                    let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &local_part, now)?;
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::NotFound);
                }
                if owner_id.as_deref() != Some(user_id) {
                    tx.commit()?;
                    return Err(StoreError::LockedByOther);
                }
            } else if owner_id.is_some() {
                tracing::error!(
                    local_part = %local_part,
                    msg_id = %msg_id,
                    "Unexpected address state in read_message: owned but neither permanent nor locked"
                );
                tx.commit()?;
                return Err(StoreError::LockedByOther);
            }

            tx.commit()?;
            (
                local_part,
                env_from,
                env_to,
                size_bytes,
                received_at,
                unread_ttl_secs,
            )
        };

        let disk_bytes = match fs::read(&blob_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(StoreError::Io(e)),
        };
        let raw = self.decompress_if_gzip(disk_bytes)?;

        let (first_read_at, expires_at) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;
            let updated = tx.execute(
                "UPDATE messages
                 SET first_read_at = COALESCE(first_read_at, ?1)
                 WHERE id = ?2 AND expires_at > ?1",
                params![now, msg_id],
            )?;
            if updated == 0 {
                tx.commit()?;
                return Err(StoreError::NotFound);
            }
            let pair: (Option<i64>, i64) = tx.query_row(
                "SELECT first_read_at, expires_at FROM messages WHERE id = ?1",
                params![msg_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            tx.commit()?;
            pair
        };

        let (local_part, env_from, env_to, size_bytes, received_at, unread_ttl_secs) = meta;
        let parsed = mime::parse_body(&raw, &env_from, &env_to);

        Ok(MessageDetail {
            id: msg_id.to_string(),
            email: self.format_email(&local_part),
            local_part,
            envelope_from: env_from,
            envelope_to: env_to,
            header_from: parsed.header_from,
            header_to: parsed.header_to,
            subject: parsed.subject,
            size_bytes,
            received_at,
            first_read_at,
            expires_at,
            unread_ttl_secs,
            text_body: parsed.text_body,
            html_srcdoc: parsed.html_srcdoc,
            blocked_remote_images: parsed.blocked_remote_images,
            blocked_remote_image_count: parsed.blocked_remote_image_count,
            attachments: parsed.attachments,
        })
    }

    pub fn get_raw_message_encoded(
        &self,
        user_id: &str,
        msg_id: &str,
        accept_gzip: bool,
        password: Option<&str>,
        now: i64,
    ) -> Result<RawBlob, StoreError> {
        let blob_path = self.blob_path_checked(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, Some(now))?;
        {
            let conn = self.lock_conn();
            let row: Option<RawAccessRow> = conn
                .query_row(
                    "SELECT a.owner_id, a.locked_until, a.is_permanent, a.lock_password_hash
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE m.id = ?1 AND m.expires_at > ?2",
                    params![msg_id, now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            let Some((owner_id, locked_until, is_perm_i, lock_hash)) = row else {
                return Err(StoreError::NotFound);
            };
            if is_perm_i != 0 {
                if owner_id.as_deref() != Some(user_id) {
                    return Err(StoreError::LockedByOther);
                }
            } else if let Some(hash) = lock_hash.as_deref() {
                if verified_hash.as_deref() != Some(hash) {
                    self.check_password_gate(hash, password)?;
                }
            } else if let Some(until) = locked_until {
                if until <= now {
                    return Err(StoreError::NotFound);
                }
                if owner_id.as_deref() != Some(user_id) {
                    return Err(StoreError::LockedByOther);
                }
            } else if owner_id.is_some() {
                tracing::error!(
                    msg_id = %msg_id,
                    "Unexpected address state in get_raw_message_encoded: owned but neither permanent nor locked"
                );
                return Err(StoreError::LockedByOther);
            }
        }

        let disk_bytes = match fs::read(&blob_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(StoreError::Io(e)),
        };

        if Self::is_gzip(&disk_bytes) {
            if accept_gzip {
                Ok(RawBlob::Gzip(disk_bytes))
            } else {
                Ok(RawBlob::Plain(self.decompress_if_gzip(disk_bytes)?))
            }
        } else {
            Ok(RawBlob::Plain(disk_bytes))
        }
    }

    pub fn get_raw_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<Vec<u8>, StoreError> {
        match self.get_raw_message_encoded(user_id, msg_id, false, password, now)? {
            RawBlob::Plain(bytes) => Ok(bytes),
            RawBlob::Gzip(bytes) => self.decompress_if_gzip(bytes),
        }
    }

    pub fn get_html_srcdoc(
        &self,
        user_id: &str,
        msg_id: &str,
        allow_remote_images: bool,
        password: Option<&str>,
        now: i64,
    ) -> Result<String, StoreError> {
        let raw = self.get_raw_message(user_id, msg_id, password, now)?;
        mime::parse_html_srcdoc(&raw, allow_remote_images).ok_or(StoreError::NotFound)
    }

    pub fn get_attachment(
        &self,
        user_id: &str,
        msg_id: &str,
        index: usize,
        password: Option<&str>,
        now: i64,
    ) -> Result<AttachmentData, StoreError> {
        let raw = self.get_raw_message(user_id, msg_id, password, now)?;
        mime::extract_attachment(&raw, index).ok_or(StoreError::NotFound)
    }

    /// Extend a live message's expiry to its policy's unread TTL from `now`
    /// (24h for temporary/catch-all mail, 7d for permanent mail).
    pub fn extend_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<i64, StoreError> {
        let _ = Self::validate_msg_id(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, Some(now))?;
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let row: Option<MessageOwnerRow> = tx
            .query_row(
                "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent, m.unread_ttl_secs,
                        a.lock_password_hash
                 FROM messages m
                 JOIN addresses a ON a.id = m.address_id
                 WHERE m.id = ?1 AND m.expires_at > ?2",
                params![msg_id, now],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((local_part, owner_id, locked_until, is_perm_i, unread_ttl_secs, lock_hash)) = row
        else {
            tx.commit()?;
            return Err(StoreError::NotFound);
        };

        if is_perm_i != 0 {
            if owner_id.as_deref() != Some(user_id) {
                tx.commit()?;
                return Err(StoreError::LockedByOther);
            }
        } else if let Some(hash) = lock_hash.as_deref() {
            if verified_hash.as_deref() != Some(hash) {
                self.check_password_gate(hash, password)?;
            }
        } else if let Some(until) = locked_until {
            if until <= now {
                let expired_blobs = Self::purge_expired_lock_for_local_part(&tx, &local_part, now)?;
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&expired_blobs);
                return Err(StoreError::NotFound);
            }
            if owner_id.as_deref() != Some(user_id) {
                tx.commit()?;
                return Err(StoreError::LockedByOther);
            }
        } else if owner_id.is_some() {
            tracing::error!(
                local_part = %local_part,
                msg_id = %msg_id,
                "Unexpected address state in extend_message: owned but neither permanent nor locked"
            );
            tx.commit()?;
            return Err(StoreError::LockedByOther);
        }

        let new_until = now + unread_ttl_secs;
        let updated = tx.execute(
            "UPDATE messages
             SET extended_until = ?1
             WHERE id = ?2 AND expires_at > ?3",
            params![new_until, msg_id, now],
        )?;
        if updated == 0 {
            tx.commit()?;
            return Err(StoreError::NotFound);
        }

        let expires_at: i64 = tx.query_row(
            "SELECT expires_at FROM messages WHERE id = ?1",
            params![msg_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(expires_at)
    }

    pub fn delete_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let _ = Self::validate_msg_id(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, None)?;
        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let row: Option<AttachmentAccessRow> = tx
                .query_row(
                    "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent, a.lock_password_hash
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE m.id = ?1",
                    params![msg_id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let Some((local_part, owner_id, locked_until, is_perm_i, lock_hash)) = row else {
                tx.commit()?;
                return Err(StoreError::NotFound);
            };

            if is_perm_i != 0 {
                if owner_id.as_deref() != Some(user_id) {
                    tx.commit()?;
                    return Err(StoreError::LockedByOther);
                }
            } else if let Some(hash) = lock_hash.as_deref() {
                if verified_hash.as_deref() != Some(hash) {
                    self.check_password_gate(hash, password)?;
                }
            } else if let Some(until) = locked_until {
                if until <= now {
                    let expired_blobs =
                        Self::purge_expired_lock_for_local_part(&tx, &local_part, now)?;
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&expired_blobs);
                    return Err(StoreError::NotFound);
                }
                if owner_id.as_deref() != Some(user_id) {
                    tx.commit()?;
                    return Err(StoreError::LockedByOther);
                }
            } else if owner_id.is_some() {
                tracing::error!(
                    local_part = %local_part,
                    msg_id = %msg_id,
                    "Unexpected address state in delete_message: owned but neither permanent nor locked"
                );
                tx.commit()?;
                return Err(StoreError::LockedByOther);
            }

            tx.execute("DELETE FROM messages WHERE id = ?1", params![msg_id])?;
            tx.commit()?;
            vec![msg_id.to_string()]
        };

        self.unlink_blobs(&to_unlink);
        Ok(())
    }

    fn is_tmp_pending(rest: &str, pending: &HashSet<String>) -> bool {
        if pending.is_empty() {
            return false;
        }
        if rest.len() > 37
            && rest.as_bytes()[rest.len() - 37] == b'-'
            && Uuid::parse_str(&rest[rest.len() - 36..]).is_ok()
        {
            let embedded = &rest[..rest.len() - 37];
            if pending.contains(embedded) {
                return true;
            }
        }
        pending
            .iter()
            .any(|id| rest.starts_with(id.as_str()) && rest.as_bytes().get(id.len()) == Some(&b'-'))
    }

    /// Trigger-maintained running totals over all message rows.
    #[cfg(test)]
    pub(crate) fn storage_stats(&self) -> Result<(i64, i64), StoreError> {
        let conn = self.lock_conn();
        let (count, bytes): (i64, i64) = conn.query_row(
            "SELECT msg_count, msg_bytes FROM storage_stats WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((count, bytes))
    }

    /// Independent scan of the message table; used by tests to validate that
    /// the trigger-maintained `storage_stats` counters never drift.
    #[cfg(test)]
    pub(crate) fn table_message_totals(&self) -> (i64, i64) {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM messages",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("failed to scan message totals")
    }

    pub fn sweep(
        &self,
        now: i64,
        orphan_grace_secs: u64,
        sweep_orphans: bool,
    ) -> Result<SweepStats, StoreError> {
        let mut stats = SweepStats::default();
        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink: Vec<String> = Vec::new();

            // 1. Expired temporary locked addresses (never touches permanent addresses!)
            {
                let mut stmt = tx.prepare(
                    "SELECT m.id FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE a.is_permanent = 0
                       AND a.locked_until IS NOT NULL
                       AND a.locked_until <= ?1",
                )?;
                let ids: Vec<String> = stmt
                    .query_map(params![now], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                to_unlink.extend(ids);
            }
            stats.expired_locks = tx.execute(
                "DELETE FROM addresses
                 WHERE is_permanent = 0
                   AND locked_until IS NOT NULL
                   AND locked_until <= ?1",
                params![now],
            )?;

            // 2. Expired messages (honors both 24h/4h temp and 7d/24h permanent TTLs automatically!)
            {
                let mut stmt = tx.prepare("SELECT id FROM messages WHERE expires_at <= ?1")?;
                let ids: Vec<String> = stmt
                    .query_map(params![now], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                to_unlink.extend(ids);
            }
            stats.expired_messages =
                tx.execute("DELETE FROM messages WHERE expires_at <= ?1", params![now])?;

            // 3. Idle unlocked addresses with no live messages
            let idle_cutoff = now - self.config.idle_unlocked_ttl_secs;
            stats.idle_addresses = tx.execute(
                "DELETE FROM addresses
                 WHERE owner_id IS NULL
                   AND is_permanent = 0
                   AND last_activity_at <= ?1
                   AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.address_id = addresses.id)",
                params![idle_cutoff],
            )?;

            // 4. Expired tombstones, old daily counters (> 3 days old), and expired unverified tokens
            stats.expired_tombstones = tx.execute(
                "DELETE FROM tombstones WHERE expires_at <= ?1",
                params![now],
            )?;
            let _ = tx.execute(
                "DELETE FROM user_relay_usage WHERE day_key < ?1",
                params![Self::day_key(now) - 3],
            );
            let _ = tx.execute(
                "DELETE FROM user_verify_usage WHERE day_key < ?1",
                params![Self::day_key(now) - 3],
            );
            let _ = tx.execute(
                "DELETE FROM forward_email_verifications
                 WHERE verified_at IS NULL
                   AND (
                       (token_expires_at IS NOT NULL AND token_expires_at <= ?1)
                       OR (token_hash IS NULL AND (token_created_at IS NULL OR token_created_at <= ?2))
                   )",
                params![now, now - 3600],
            );

            tx.commit()?;
            if stats.expired_locks > 0
                || stats.expired_messages > 0
                || stats.idle_addresses > 0
                || stats.expired_tombstones > 0
            {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            to_unlink
        };

        stats.unlinked_blobs = self.unlink_blobs(&to_unlink);

        if sweep_orphans {
            let cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(orphan_grace_secs))
                .unwrap_or(UNIX_EPOCH);
            let mut tmp_candidates: Vec<(PathBuf, String)> = Vec::new();
            let mut eml_candidates: Vec<(PathBuf, String)> = Vec::new();

            if let Ok(entries) = fs::read_dir(self.config.blobs_dir()) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let modified = meta.modified().unwrap_or(UNIX_EPOCH);
                    if modified > cutoff {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if let Some(rest) = name.strip_prefix(".tmp-") {
                        let rest = rest.to_string();
                        tmp_candidates.push((path, rest));
                    } else if let Some(id) = name.strip_suffix(".eml") {
                        let id = id.to_string();
                        eml_candidates.push((path, id));
                    }
                }
            }

            let mut to_remove: Vec<PathBuf> = Vec::new();

            // Check .tmp-* files against pending_blobs first (no conn lock held)
            if !tmp_candidates.is_empty() {
                let pending = self.lock_pending_blobs();
                for (path, rest) in tmp_candidates {
                    if !Self::is_tmp_pending(&rest, &pending) {
                        to_remove.push(path);
                    }
                }
            }

            // Check .eml files in ~64-item batches: pending_blobs first, then
            // one DB lookup per batch (SELECT ... IN (...))
            for chunk in eml_candidates.chunks(64) {
                let non_pending: Vec<&(PathBuf, String)> = {
                    let pending = self.lock_pending_blobs();
                    chunk
                        .iter()
                        .filter(|(_, id)| !pending.contains(id))
                        .collect()
                };
                if non_pending.is_empty() {
                    continue;
                }
                let conn = self.lock_conn();
                let placeholders = non_pending
                    .iter()
                    .map(|_| "?")
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!("SELECT id FROM messages WHERE id IN ({placeholders})");
                let live_ids: HashSet<String> = {
                    let mut stmt = conn.prepare(&sql)?;
                    let ids: Vec<&str> = non_pending.iter().map(|(_, id)| id.as_str()).collect();
                    let rows =
                        stmt.query_map(rusqlite::params_from_iter(ids), |r| r.get::<_, String>(0))?;
                    rows.collect::<Result<HashSet<_>, _>>()?
                };
                for (path, id) in non_pending {
                    if !live_ids.contains(id) {
                        to_remove.push(path.clone());
                    }
                }
            }

            for path in to_remove {
                if fs::remove_file(&path).is_ok() {
                    stats.orphan_blobs += 1;
                }
            }
        }

        Ok(stats)
    }
}

fn random_short_id(len: usize) -> String {
    let mut rng = rand::rng();
    (0..len)
        .map(|_| {
            let idx = rng.random_range(0..SHORT_ALPHABET.len());
            SHORT_ALPHABET[idx] as char
        })
        .collect()
}
