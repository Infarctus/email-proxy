use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tower::ServiceExt;

use crate::config::{AuthConfig, AuthMode, Config, ENV_KEYS, SmtpRelayConfig};
use crate::config_file::{self, ConfigError};
use crate::forward::{self, Forwarder};
use crate::http::{self, AppState, MailEvent, MailEventKind};
use crate::mime::{self, AttachmentData, ForwardParts};
use crate::smtp;
use crate::store::{
    DeliveryPlan, ForwardingPatch, Store, StoreError, VerifyDecisionOutcome, VerifyPrep,
};

fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub(crate) fn test_config(dir: &TempDir) -> Arc<Config> {
    test_config_with_auth(dir, AuthConfig::default())
}

pub(crate) fn test_config_with_auth(dir: &TempDir, auth: AuthConfig) -> Arc<Config> {
    init_crypto();
    let cfg = Config {
        mail_domain: "example.org".to_string(),
        smtp_hostname: "mx.example.org".to_string(),
        smtp_bind: "127.0.0.1:0".to_string(),
        http_bind: "127.0.0.1:0".to_string(),
        data_dir: dir.path().to_path_buf(),
        tls_cert_path: None,
        tls_key_path: None,
        public_origin: "https://inbox.example.org".to_string(),
        allowed_hosts: Vec::new(),
        internal_auth_token: None,
        auth,
        log_level: "info".to_string(),
        config_file: None,
        config_permissions_warning: None,
        unread_ttl_secs: 24 * 3600,
        read_ttl_secs: 4 * 3600,
        permanent_unread_ttl_secs: 7 * 24 * 3600,
        permanent_read_ttl_secs: 24 * 3600,
        lock_duration_secs: 7 * 24 * 3600,
        max_lock_horizon_secs: 7 * 24 * 3600,
        idle_unlocked_ttl_secs: 24 * 3600,
        tombstone_ttl_secs: 90 * 24 * 3600,
        max_message_bytes: 1024 * 1024,
        max_recipients: 10,
        max_total_bytes: 10 * 1024 * 1024,
        max_unclaimed_bytes: 5 * 1024 * 1024,
        max_unclaimed_messages: 50,
        max_messages_per_address: 20,
        max_bytes_per_address: 4 * 1024 * 1024,
        max_locks_per_user: 5,
        max_permanent_per_user: 5,
        max_conns_per_ip: 10,
        max_smtp_conns_global: 32,
        max_smtp_inflight_bytes: 4 * 1024 * 1024,
        max_msgs_per_ip_per_min: 50,
        max_msgs_per_ip_per_day: 1000,
        max_bytes_per_ip_per_day: 256 * 1024 * 1024,
        max_http_render_inflight_bytes: 16 * 1024 * 1024,
        max_sse_per_user: 4,
        max_password_concurrency: 4,
        enable_email_forwarding: true,
        enable_discord_forwarding: true,
        verify_token_ttl_secs: 24 * 3600,
        max_verify_emails_per_user_per_day: 10,
        max_forward_bytes: 512 * 1024,
        max_forward_inflight_bytes: 4 * 1024 * 1024,
        max_relay_emails_per_user_per_day: 100,
        smtp_relay: None,
    };
    cfg.validate().unwrap();
    Arc::new(cfg)
}

fn verify_email_for_test(store: &Store, user_id: &str, email: &str, now: i64) {
    match store
        .prepare_email_verification(user_id, email, now)
        .unwrap()
    {
        VerifyPrep::AlreadyVerified => {}
        VerifyPrep::SendToken { token, .. } => {
            assert!(matches!(
                store.confirm_verification_token(&token, now + 1).unwrap(),
                VerifyDecisionOutcome::Confirmed { .. }
            ));
        }
        VerifyPrep::SuppressedRefused => panic!("unexpected permanent refusal in test setup"),
    }
}

fn sample_raw_mail(subject: &str, html: &str) -> Vec<u8> {
    format!(
        "From: Sender <sender@example.com>\r\n\
         To: test@example.org\r\n\
         Subject: {subject}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary=\"b1\"\r\n\
         \r\n\
         --b1\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Hello plain text 123456\r\n\
         --b1\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         \r\n\
         {html}\r\n\
         --b1--\r\n"
    )
    .into_bytes()
}

#[test]
fn retention_24h_unread_and_4h_read_never_extends() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;

    let raw = sample_raw_mail("Verify code", "<p>Code <b>999</b></p>");
    let (msg1, _) = store
        .ingest_message("alice", "no-reply@svc.test", "alice@example.org", &raw, t0)
        .unwrap();
    let (msg2, _) = store
        .ingest_message("alice", "no-reply@svc.test", "alice@example.org", &raw, t0)
        .unwrap();

    let (_, list) = store.get_inbox("100001", "alice", t0 + 3600).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|m| m.first_read_at.is_none()));
    assert!(list.iter().all(|m| m.expires_at == t0 + 24 * 3600));

    let detail1 = store
        .read_message("100001", &msg1, None, t0 + 3600)
        .unwrap();
    assert_eq!(detail1.first_read_at, Some(t0 + 3600));
    assert_eq!(detail1.expires_at, t0 + 5 * 3600);

    assert!(matches!(
        store.read_message("100001", &msg1, None, t0 + 5 * 3600),
        Err(StoreError::NotFound)
    ));
    let (_, list_5h) = store.get_inbox("100001", "alice", t0 + 5 * 3600).unwrap();
    assert_eq!(list_5h.len(), 1);
    assert_eq!(list_5h[0].id, msg2);

    let detail2 = store
        .read_message("100001", &msg2, None, t0 + 22 * 3600)
        .unwrap();
    assert_eq!(detail2.expires_at, t0 + 24 * 3600);

    let stats = store.sweep(t0 + 24 * 3600, 0, true).unwrap();
    assert_eq!(stats.expired_messages, 2);
    assert!(!store.blob_path(&msg1).exists());
    assert!(!store.blob_path(&msg2).exists());
}

#[test]
fn quota_unclaimed_fifo_never_evicts_owned_mail() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.max_unclaimed_messages = 2;
    let store = Store::open(Arc::new(cfg)).unwrap();
    let t0 = 1_700_000_000;
    let raw = sample_raw_mail("Keep me", "<p>Important</p>");

    // Owned/locked inbox is never evicted by unclaimed traffic.
    store
        .lock_address("111111", "Alice", "alice-owned", None, t0)
        .unwrap();
    let (owned_msg, _) = store
        .ingest_message(
            "alice-owned",
            "a@b.test",
            "alice-owned@example.org",
            &raw,
            t0,
        )
        .unwrap();

    // Unclaimed pool uses global FIFO eviction so spam cannot DoS public delivery.
    let (_u1, _) = store
        .ingest_message("alice-box", "a@b.test", "alice-box@example.org", &raw, t0)
        .unwrap();
    let (u2, _) = store
        .ingest_message("bob-box", "a@b.test", "bob-box@example.org", &raw, t0 + 1)
        .unwrap();
    let (u3, _) = store
        .ingest_message(
            "legit-box",
            "bank@b.test",
            "legit-box@example.org",
            &raw,
            t0 + 2,
        )
        .unwrap();

    // Oldest unclaimed (alice-box) evicted; bob-box, legit-box, and alice-owned remain.
    let (_, a_msgs) = store.get_inbox("111111", "alice-box", t0 + 10).unwrap();
    assert!(a_msgs.is_empty());
    let (_, b_msgs) = store.get_inbox("111111", "bob-box", t0 + 10).unwrap();
    assert_eq!(b_msgs.len(), 1);
    assert_eq!(b_msgs[0].id, u2);
    let (_, l_msgs) = store.get_inbox("111111", "legit-box", t0 + 10).unwrap();
    assert_eq!(l_msgs.len(), 1);
    assert_eq!(l_msgs[0].id, u3);
    let (_, owned_msgs) = store.get_inbox("111111", "alice-owned", t0 + 10).unwrap();
    assert_eq!(owned_msgs.len(), 1);
    assert_eq!(owned_msgs[0].id, owned_msg);
}

#[test]
fn lock_ownership_extend_cap_and_expiry_deletes_all_mail() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;
    let day = 86_400;

    let raw = sample_raw_mail("Secret", "<p>Private</p>");
    let (msg_id, _) = store
        .ingest_message("secretbox", "a@b.test", "secretbox@example.org", &raw, t0)
        .unwrap();

    let locked = store
        .lock_address("111111", "Alice", "secretbox", None, t0)
        .unwrap();
    assert!(locked.locked);
    assert_eq!(locked.locked_until, Some(t0 + 7 * day));

    assert!(matches!(
        store.get_inbox("222222", "secretbox", t0 + 60),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.read_message("222222", &msg_id, None, t0 + 60),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.extend_lock("222222", "secretbox", None, t0 + 60),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.delete_address("222222", "secretbox", None, t0 + 60),
        Err(StoreError::LockedByOther)
    ));

    let t_ext = t0 + 2 * day;
    let mut last_until = locked.locked_until.unwrap();
    for _ in 0..10 {
        let ext = store
            .extend_lock("111111", "secretbox", None, t_ext)
            .unwrap();
        last_until = ext.locked_until.unwrap();
    }
    assert_eq!(last_until, t_ext + 7 * day);

    let (late_msg, late_owner) = store
        .ingest_message(
            "secretbox",
            "a@b.test",
            "secretbox@example.org",
            &raw,
            last_until - 3600,
        )
        .unwrap();
    assert_eq!(late_owner.as_deref(), Some("111111"));
    assert!(store.blob_path(&late_msg).exists());

    let (view, msgs) = store.get_inbox("222222", "secretbox", last_until).unwrap();
    assert!(!view.locked);
    assert!(msgs.is_empty());
    assert!(!store.blob_path(&late_msg).exists());
}

#[test]
fn none_mode_password_locks_and_permanent_disabled() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config_with_auth(
        &dir,
        AuthConfig {
            mode: AuthMode::None,
            ..AuthConfig::default()
        },
    );
    let store = Store::open(cfg).unwrap();
    let t0 = 1_700_000_000;
    let day = 86_400;

    // Permanent slots are impossible in none mode.
    assert!(matches!(
        store.create_permanent_address("anonymous", "Alice", Some("permbox"), "short", t0),
        Err(StoreError::PermanentDisabled)
    ));

    // Locking requires a password.
    assert!(matches!(
        store.lock_address("anonymous", "Alice", "secretbox", None, t0),
        Err(StoreError::PasswordRequired)
    ));

    // Locking with a password keeps ownership NULL and stores only the hash.
    let locked = store
        .lock_address("anonymous", "Alice", "secretbox", Some("hunter2pass"), t0)
        .unwrap();
    assert!(locked.locked);
    assert_eq!(locked.locked_until, Some(t0 + 7 * day));
    assert_eq!(locked.owner_name, None);

    // Mail flows in after the lock.
    let raw = sample_raw_mail("Secret", "<p>Private</p>");
    let (msg_id, _) = store
        .ingest_message(
            "secretbox",
            "a@b.test",
            "secretbox@example.org",
            &raw,
            t0 + 10,
        )
        .unwrap();

    // The anonymous identity's address list shows every password-locked
    // address (owner stays NULL in none mode).
    let (perm_list, locked_list) = store.list_user_addresses("anonymous", t0 + 20).unwrap();
    assert!(perm_list.is_empty());
    assert_eq!(locked_list.len(), 1);
    assert_eq!(locked_list[0].local_part, "secretbox");

    // Every read path is gated behind the password.
    assert!(matches!(
        store.get_inbox_with_password("anonymous", "secretbox", None, t0 + 60),
        Err(StoreError::PasswordRequired)
    ));
    assert!(matches!(
        store.get_inbox_with_password("anonymous", "secretbox", Some("wrongpw1"), t0 + 60),
        Err(StoreError::WrongPassword)
    ));
    let (view, msgs) = store
        .get_inbox_with_password("anonymous", "secretbox", Some("hunter2pass"), t0 + 60)
        .unwrap();
    assert_eq!(view.local_part, "secretbox");
    assert_eq!(msgs.len(), 1);

    assert!(matches!(
        store.read_message("anonymous", &msg_id, None, t0 + 60),
        Err(StoreError::PasswordRequired)
    ));
    assert!(matches!(
        store.read_message("anonymous", &msg_id, Some("wrongpw1"), t0 + 60),
        Err(StoreError::WrongPassword)
    ));
    store
        .read_message("anonymous", &msg_id, Some("hunter2pass"), t0 + 60)
        .unwrap();

    assert!(matches!(
        store.extend_message("anonymous", &msg_id, None, t0 + 60),
        Err(StoreError::PasswordRequired)
    ));
    store
        .extend_message("anonymous", &msg_id, Some("hunter2pass"), t0 + 60)
        .unwrap();

    assert!(matches!(
        store.get_raw_message("anonymous", &msg_id, None, t0 + 60),
        Err(StoreError::PasswordRequired)
    ));
    store
        .get_raw_message("anonymous", &msg_id, Some("hunter2pass"), t0 + 60)
        .unwrap();

    // Lock extension and forwarding settings are gated too.
    assert!(matches!(
        store.extend_lock("anonymous", "secretbox", None, t0 + 60),
        Err(StoreError::PasswordRequired)
    ));
    let ext = store
        .extend_lock("anonymous", "secretbox", Some("hunter2pass"), t0 + 60)
        .unwrap();
    assert_eq!(ext.locked_until, Some(t0 + 60 + 7 * day));

    // Re-locking an already password-locked address requires the same password.
    assert!(matches!(
        store.lock_address(
            "anonymous",
            "Alice",
            "secretbox",
            Some("nope123456"),
            t0 + 90
        ),
        Err(StoreError::WrongPassword)
    ));

    // generate_address with lock_immediately requires a password in none mode.
    assert!(matches!(
        store.generate_address("anonymous", "Alice", "uuid", true, None, t0 + 90),
        Err(StoreError::PasswordRequired)
    ));
    let generated = store
        .generate_address(
            "anonymous",
            "Alice",
            "uuid",
            true,
            Some("genpw12345"),
            t0 + 90,
        )
        .unwrap();
    assert!(generated.locked);
    assert_eq!(generated.owner_name, None);

    // Deletion requires the password; the correct one deletes the address and mail.
    assert!(matches!(
        store.delete_address("anonymous", "secretbox", None, t0 + 120),
        Err(StoreError::PasswordRequired)
    ));
    assert!(matches!(
        store.delete_address("anonymous", "secretbox", Some("wrongpw1"), t0 + 120),
        Err(StoreError::WrongPassword)
    ));
    store
        .delete_address("anonymous", "secretbox", Some("hunter2pass"), t0 + 120)
        .unwrap();
    assert!(!store.blob_path(&msg_id).exists());

    // Promoting to permanent is impossible in none mode even with the password.
    let reborn = store
        .lock_address(
            "anonymous",
            "Alice",
            "freshbox",
            Some("freshpw1234"),
            t0 + 150,
        )
        .unwrap();
    assert!(!reborn.is_permanent);
    let _ = store
        .ingest_message(
            "freshbox",
            "a@b.test",
            "freshbox@example.org",
            &raw,
            t0 + 160,
        )
        .unwrap();
    assert!(matches!(
        store.promote_to_permanent("anonymous", "Alice", "freshbox", t0 + 170),
        Err(StoreError::PermanentDisabled)
    ));
}

#[test]
fn permanent_slots_limit_tombstone_promote_and_7d_24h_ttl() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;
    let day = 86_400;

    // Create 5 permanent slots
    for i in 1..=5 {
        let p = store
            .create_permanent_address("111111", "Alice", Some(&format!("perm{i}")), "short", t0)
            .unwrap();
        assert!(p.is_permanent);
        assert!(p.locked_until.is_none());
    }
    // 6th slot rejected
    assert!(matches!(
        store.create_permanent_address("111111", "Alice", Some("perm6"), "short", t0),
        Err(StoreError::PermanentLimitReached)
    ));

    // Permanent address with forwarding OFF: 7d unread / 24h read!
    let raw = sample_raw_mail("Perm Mail", "<p>Permanent</p>");
    let (msg_id, owner) = store
        .ingest_message("perm1", "s@x.test", "perm1@example.org", &raw, t0)
        .unwrap();
    assert_eq!(owner.as_deref(), Some("111111"));

    // Still unread at +6 days
    let (_, list_6d) = store.get_inbox("111111", "perm1", t0 + 6 * day).unwrap();
    assert_eq!(list_6d.len(), 1);
    assert_eq!(list_6d[0].expires_at, t0 + 7 * day);

    // Read at +1 day => expires at +2 days (24h read TTL)
    let detail = store
        .read_message("111111", &msg_id, None, t0 + day)
        .unwrap();
    assert_eq!(detail.expires_at, t0 + 2 * day);

    // Sweep at +30 days deletes expired message, NEVER deletes the permanent address!
    let stats = store.sweep(t0 + 30 * day, 0, true).unwrap();
    assert_eq!(stats.expired_locks, 0);
    assert_eq!(stats.expired_messages, 1);
    let (perms, _) = store.list_user_addresses("111111", t0 + 30 * day).unwrap();
    assert_eq!(perms.len(), 5);

    // Release perm5 => 90-day tombstone prevents Bob from claiming it!
    store
        .delete_address("111111", "perm5", None, t0 + 30 * day)
        .unwrap();
    assert!(matches!(
        store.create_permanent_address("222222", "Bob", Some("perm5"), "short", t0 + 31 * day),
        Err(StoreError::Tombstoned)
    ));
    assert!(matches!(
        store.lock_address("222222", "Bob", "perm5", None, t0 + 31 * day),
        Err(StoreError::Tombstoned)
    ));

    // Promote a temporary locked address to the freed 5th permanent slot => bumps existing msg TTL to 7d/24h!
    store
        .lock_address("111111", "Alice", "tempbox", None, t0 + 31 * day)
        .unwrap();
    let (temp_msg, _) = store
        .ingest_message(
            "tempbox",
            "s@x.test",
            "tempbox@example.org",
            &raw,
            t0 + 31 * day,
        )
        .unwrap();
    let promoted = store
        .promote_to_permanent("111111", "Alice", "tempbox", t0 + 31 * day + 60)
        .unwrap();
    assert!(promoted.is_permanent);
    let (_, msgs) = store
        .get_inbox("111111", "tempbox", t0 + 31 * day + 120)
        .unwrap();
    assert_eq!(msgs[0].id, temp_msg);
    assert_eq!(msgs[0].expires_at, t0 + 31 * day + 7 * day);
}

#[test]
fn forwarding_validation_ssrf_loops_and_plus_routing() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;

    // Webhook SSRF validation
    let good_wh = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    assert!(Store::validate_discord_webhook(good_wh).is_ok());
    assert!(Store::validate_discord_webhook("http://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234567890").is_err());
    assert!(Store::validate_discord_webhook("https://169.254.169.254/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234567890").is_err());
    assert!(Store::validate_discord_webhook("https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234567890?wait=true").is_err());

    // Email loop validation
    assert!(Store::validate_forward_email("user@gmail.com", "example.org").is_ok());
    assert!(Store::validate_forward_email("loop@example.org", "example.org").is_err());
    assert!(Store::validate_forward_email("loop@sub.example.org", "example.org").is_err());
    assert!(Store::validate_forward_email("bad\r\n@gmail.com", "example.org").is_err());

    // Save defaults, verify masked GET and null-means-unchanged PUT
    let s1 = store
        .update_user_settings(
            "111111",
            Some("alice@gmail.com".to_string()),
            false,
            Some(good_wh.to_string()),
            false,
            t0,
        )
        .unwrap();
    assert_eq!(s1.default_forward_email.as_deref(), Some("alice@gmail.com"));
    assert!(s1.default_forward_webhook_set);
    assert!(
        !s1.default_forward_webhook_masked
            .as_deref()
            .unwrap()
            .contains("abcdef")
    );

    // Updating only email with None webhook keeps saved webhook intact
    let s2 = store
        .update_user_settings(
            "111111",
            Some("alice2@gmail.com".to_string()),
            false,
            None,
            false,
            t0 + 1,
        )
        .unwrap();
    assert_eq!(
        s2.default_forward_email.as_deref(),
        Some("alice2@gmail.com")
    );
    assert!(s2.default_forward_webhook_set);

    // Create permanent slot "john", enable webhook forwarding => resolves no_store=true + plus-addressing routes to "john"!
    store
        .create_permanent_address("111111", "Alice", Some("john"), "short", t0)
        .unwrap();
    store
        .update_address_forwarding(
            "111111",
            "john",
            ForwardingPatch {
                forward_email_enabled: Some(false),
                forward_webhook_enabled: Some(true),
                forward_keep_copy: None,
                forward_email_override: None,
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            t0 + 2,
        )
        .unwrap();

    match store.resolve_delivery_plan("john+netflix", t0 + 3).unwrap() {
        DeliveryPlan::Deliver {
            routed_local_part,
            is_permanent,
            no_store,
            forward_webhook_enabled,
            forward_webhook_target,
            ..
        } => {
            assert_eq!(routed_local_part, "john");
            assert!(is_permanent);
            assert!(no_store);
            assert!(forward_webhook_enabled);
            assert_eq!(forward_webhook_target.as_deref(), Some(good_wh));
        }
        DeliveryPlan::Blackhole => panic!("unexpected blackhole"),
    }

    // Loop header detection
    assert!(mime::has_forwarded_loop_header(
        b"From: a@b.com\r\nX-Email-Proxy-Forwarded: 1\r\nSubject: Hi\r\n\r\nBody"
    ));
    assert!(!mime::has_forwarded_loop_header(
        b"From: a@b.com\r\nSubject: Hi\r\n\r\nBody"
    ));
}

#[test]
fn generate_uuid_and_short_addresses() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;

    let uuid_addr = store
        .generate_address("111111", "Alice", "uuid", true, None, t0)
        .unwrap();
    assert_eq!(uuid_addr.local_part.len(), 36);
    assert!(uuid_addr.email.ends_with("@example.org"));
    assert!(uuid_addr.locked);

    let short_addr = store
        .generate_address("111111", "Alice", "short", false, None, t0)
        .unwrap();
    assert_eq!(short_addr.local_part.len(), 8);
    assert!(!short_addr.locked);

    let list = store.list_locked_addresses("111111", t0 + 1).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].local_part, uuid_addr.local_part);
}

#[test]
fn html_sanitization_blocks_scripts_data_links_and_remote_images() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;

    let nasty_html = r#"
        <div>Click <a href="https://example.com/verify">Verify</a></div>
        <script>alert(1)</script>
        <img src="https://evil.tracker/pixel.gif" alt="track">
        <a href="javascript:alert(2)">BadJS</a>
        <a href="data:text/html,<script>alert(3)</script>">BadData</a>
    "#;
    let raw = sample_raw_mail("HTML\u{202E}Test", nasty_html);
    let (msg_id, _) = store
        .ingest_message("htmlbox", "a@b.test", "htmlbox@example.org", &raw, t0)
        .unwrap();

    let detail = store.read_message("111111", &msg_id, None, t0 + 1).unwrap();
    assert_eq!(detail.subject, "HTMLTest");

    let srcdoc = detail.html_srcdoc.unwrap();
    assert!(detail.blocked_remote_images);
    assert_eq!(detail.blocked_remote_image_count, 1);
    assert!(srcdoc.contains("class=\"theme-dark\""));
    assert!(!srcdoc.contains("<script"));
    assert!(!srcdoc.contains("evil.tracker"));
    assert!(!srcdoc.contains("javascript:"));
    assert!(!srcdoc.contains("data:text/html"));
    assert!(srcdoc.contains("https://example.com/verify"));
    assert!(srcdoc.contains("form-action 'none'; base-uri 'none';"));
    assert!(!srcdoc.contains("target=\"_blank\" target=\"_blank\""));

    let remote_doc = store
        .get_html_srcdoc("111111", &msg_id, true, None, t0 + 2)
        .unwrap();
    assert!(remote_doc.contains("evil.tracker/pixel.gif"));
    assert!(!remote_doc.contains("<script"));
    assert!(!remote_doc.contains("data:text/html"));
    assert!(remote_doc.contains("img-src data: https: http:"));
    assert!(remote_doc.contains("no-referrer"));

    assert!(matches!(
        store.get_raw_message("111111", "../../etc/passwd", None, t0 + 2),
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn end_to_end_smtp_and_http_api() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    let srv_events = events_tx.clone();
    let srv_fwd = forwarder.clone();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, srv_cfg, srv_store, tls, srv_events, srv_fwd).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();

    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 mx.example.org"));

    reader
        .get_mut()
        .write_all(b"EHLO sender.example\r\n")
        .await
        .unwrap();
    let mut ehlo_lines = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        ehlo_lines.push_str(&line);
        if line.starts_with("250 ") {
            break;
        }
    }
    assert!(!ehlo_lines.contains("SMTPUTF8"));

    reader
        .get_mut()
        .write_all(b"MAIL FROM:<bot@sender.example>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    reader
        .get_mut()
        .write_all(b"RCPT TO:<victim@gmail.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("550 "));

    reader
        .get_mut()
        .write_all(b"RCPT TO:<CatchMe@Example.ORG>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    let body = b"From: Bot <bot@sender.example>\r\nTo: catchme@example.org\r\nSubject: Hello SMTP\r\n\r\n..dot-stuffed line\r\n.\nafter-bare-lf\r\n.\r\n";
    reader.get_mut().write_all(body).await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    reader.get_mut().write_all(b"QUIT\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("221 "));

    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let idx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("x-auth-user", "100000000000000001")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idx_resp.status(), StatusCode::OK);
    assert_eq!(idx_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        idx_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert!(
        idx_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );

    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-auth-user", "100000000000000001")
                .header("x-auth-name", "Ren%C3%A9e%20%E2%9C%A8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_bytes = axum::body::to_bytes(me_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let me_json: serde_json::Value = serde_json::from_slice(&me_bytes).unwrap();
    assert_eq!(me_json["name"], "Renée ✨");
    assert_eq!(me_json["permanent_slots_max"], 5);

    let inbox_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/addresses/catchme")
                .header("x-auth-user", "100000000000000001")
                .header("x-auth-name", "Owner")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inbox_resp.status(), StatusCode::OK);
    let inbox_bytes = axum::body::to_bytes(inbox_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let inbox_json: serde_json::Value = serde_json::from_slice(&inbox_bytes).unwrap();
    assert_eq!(inbox_json["messages"].as_array().unwrap().len(), 1);
    let msg_id = inbox_json["messages"][0]["id"].as_str().unwrap();

    // Cross-origin PUT /api/settings rejected by CSRF!
    let csrf_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/settings")
                .header("x-auth-user", "100000000000000001")
                .header("origin", "https://evil.test")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"default_forward_email":"a@b.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_put.status(), StatusCode::FORBIDDEN);

    let read_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/messages/{msg_id}/read"))
                .header("x-auth-user", "100000000000000001")
                .header("origin", "https://inbox.example.org")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_resp.status(), StatusCode::OK);
    let read_bytes = axum::body::to_bytes(read_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let read_json: serde_json::Value = serde_json::from_slice(&read_bytes).unwrap();
    assert_eq!(read_json["subject"], "Hello SMTP");
    let text = read_json["text_body"].as_str().unwrap();
    assert!(text.contains(".dot-stuffed line"));
    assert!(text.contains("after-bare-lf"));
}

#[tokio::test]
async fn sse_pushes_owned_and_watched_without_leaking_others() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);

    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        forwarder,
        events_tx.clone(),
        Arc::new(AtomicBool::new(true)),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut alice_sock = TcpStream::connect(addr).await.unwrap();
    alice_sock
        .write_all(
            b"GET /api/events?address=shared-catchall HTTP/1.1\r\nHost: localhost\r\nX-Auth-User: 111111\r\n\r\n",
        )
        .await
        .unwrap();
    let mut alice_reader = BufReader::new(alice_sock);

    let mut bob_sock = TcpStream::connect(addr).await.unwrap();
    bob_sock
        .write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\nX-Auth-User: 222222\r\n\r\n")
        .await
        .unwrap();
    let mut bob_reader = BufReader::new(bob_sock);

    async fn read_until_ready(r: &mut BufReader<TcpStream>) {
        let mut line = String::new();
        loop {
            line.clear();
            tokio::time::timeout(Duration::from_secs(2), r.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            if line.starts_with("data: ok") {
                break;
            }
        }
    }
    read_until_ready(&mut alice_reader).await;
    read_until_ready(&mut bob_reader).await;

    let _ = events_tx.send(MailEvent {
        kind: MailEventKind::Forwarded,
        local_part: "alice-secret".to_string(),
        owner_id: Some("111111".to_string()),
    });

    let mut alice_buf = String::new();
    loop {
        let mut l = String::new();
        tokio::time::timeout(Duration::from_secs(2), alice_reader.read_line(&mut l))
            .await
            .unwrap()
            .unwrap();
        alice_buf.push_str(&l);
        if alice_buf.contains("alice-secret") {
            break;
        }
    }
    assert!(alice_buf.contains("event: forwarded"));

    let _ = events_tx.send(MailEvent {
        kind: MailEventKind::Mail,
        local_part: "shared-catchall".to_string(),
        owner_id: None,
    });
    alice_buf.clear();
    loop {
        let mut l = String::new();
        tokio::time::timeout(Duration::from_secs(2), alice_reader.read_line(&mut l))
            .await
            .unwrap()
            .unwrap();
        alice_buf.push_str(&l);
        if alice_buf.contains("shared-catchall") {
            break;
        }
    }

    let _ = events_tx.send(MailEvent {
        kind: MailEventKind::Mail,
        local_part: "bob-only".to_string(),
        owner_id: Some("222222".to_string()),
    });
    let mut bob_buf = String::new();
    loop {
        let mut l = String::new();
        tokio::time::timeout(Duration::from_secs(2), bob_reader.read_line(&mut l))
            .await
            .unwrap()
            .unwrap();
        bob_buf.push_str(&l);
        if bob_buf.contains("bob-only") {
            break;
        }
    }
    assert!(!bob_buf.contains("alice-secret"));
    assert!(!bob_buf.contains("shared-catchall"));
}

#[tokio::test]
async fn gzip_on_disk_and_raw_passthrough_plus_legacy_uncompressed() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let now = Store::now_secs();

    let repeated = "<p>Welcome to Example verification email! </p>".repeat(200);
    let raw = sample_raw_mail("Gzip Test", &repeated);
    let (msg_id, _) = store
        .ingest_message("gzbox", "a@b.test", "gzbox@example.org", &raw, now)
        .unwrap();

    let on_disk = std::fs::read(store.blob_path(&msg_id)).unwrap();
    assert_eq!(&on_disk[..2], &[0x1f, 0x8b]);
    assert!(on_disk.len() * 5 < raw.len());

    let (events_tx, _) = broadcast::channel::<MailEvent>(8);
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    let gz_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/messages/{msg_id}/raw"))
                .header("x-auth-user", "100000000000000001")
                .header("accept-encoding", "gzip, br")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert_eq!(gz_resp.headers().get("content-encoding").unwrap(), "gzip");
    let gz_body = axum::body::to_bytes(gz_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(&gz_body[..], &on_disk[..]);

    let plain_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/messages/{msg_id}/raw"))
                .header("x-auth-user", "100000000000000001")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), StatusCode::OK);
    assert!(plain_resp.headers().get("content-encoding").is_none());
    let plain_body = axum::body::to_bytes(plain_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(&plain_body[..], &raw[..]);

    std::fs::write(store.blob_path(&msg_id), &raw).unwrap();
    let detail = store
        .read_message("100000000000000001", &msg_id, None, now + 1)
        .unwrap();
    assert_eq!(detail.subject, "Gzip Test");
}

#[test]
fn extend_opened_message_and_migrate_legacy_v1_preserving_extended_until() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let t0 = 1_700_000_000;

    // Simulate an existing v1 DB with an already-extended message
    {
        std::fs::create_dir_all(cfg.blobs_dir()).unwrap();
        let conn = rusqlite::Connection::open(cfg.db_path()).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE addresses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                local_part TEXT NOT NULL UNIQUE,
                owner_id TEXT,
                owner_name TEXT,
                created_at INTEGER NOT NULL,
                last_activity_at INTEGER NOT NULL,
                locked_until INTEGER,
                extensions INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE messages (
                id TEXT PRIMARY KEY,
                address_id INTEGER NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
                received_at INTEGER NOT NULL,
                first_read_at INTEGER,
                extended_until INTEGER,
                expires_at INTEGER GENERATED ALWAYS AS (
                    MAX(
                        MIN(received_at + 86400, COALESCE(first_read_at + 14400, received_at + 86400)),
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
            ",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions)
             VALUES ('legacybox', '111111', 'Alice', ?1, ?1, ?2, 0)",
            rusqlite::params![t0, t0 + 7 * 86400],
        )
        .unwrap();
        let legacy_id = uuid::Uuid::now_v7().to_string();
        conn.execute(
            "INSERT INTO messages (id, address_id, received_at, first_read_at, extended_until, size_bytes, envelope_from, envelope_to, header_from, header_to, subject, snippet, has_attachments)
             VALUES (?1, 1, ?2, ?3, ?4, 100, 'a@b.test', 'legacybox@example.org', 'a@b.test', 'legacybox@example.org', 'Old', 'Old', 0)",
            rusqlite::params![legacy_id, t0, t0 + 100, t0 + 30 * 3600],
        )
        .unwrap();
    }

    // Opening Store migrates v0/v1 -> v2 preserving extended_until!
    let store = Store::open(cfg).unwrap();
    let (_, legacy_msgs) = store
        .get_inbox("111111", "legacybox", t0 + 25 * 3600)
        .unwrap();
    assert_eq!(legacy_msgs.len(), 1);
    assert_eq!(legacy_msgs[0].expires_at, t0 + 30 * 3600);

    // Also test extending a newly opened message to 24h
    let raw = sample_raw_mail("Keep 24h", "<p>Important</p>");
    let (msg_id, _) = store
        .ingest_message("extbox", "a@b.test", "extbox@example.org", &raw, t0)
        .unwrap();
    store
        .lock_address("111111", "Alice", "extbox", None, t0)
        .unwrap();

    let detail = store
        .read_message("111111", &msg_id, None, t0 + 3600)
        .unwrap();
    assert_eq!(detail.expires_at, t0 + 5 * 3600);

    let exp1 = store
        .extend_message("111111", &msg_id, None, t0 + 2 * 3600)
        .unwrap();
    assert_eq!(exp1, t0 + 26 * 3600);
}

#[test]
fn tombstone_blackholes_mail_blocks_plus_bypass_and_routes_owned_plus_lookup() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.max_messages_per_address = 2;
    let store = Store::open(Arc::new(cfg)).unwrap();
    let t0 = 1_700_000_000;

    // Alice owns permanent "alice"
    store
        .create_permanent_address("111111", "Alice", Some("alice"), "short", t0)
        .unwrap();

    // Bob cannot lock "alice+netflix" while Alice owns "alice"
    assert!(matches!(
        store.lock_address("222222", "Bob", "alice+netflix", None, t0 + 10),
        Err(StoreError::LockedByOther)
    ));

    // Mail to "alice+shop" routes to "alice"; Alice can open "alice+shop", Bob gets LockedByOther
    let raw = sample_raw_mail("Shop Receipt", "<p>Order #1</p>");
    store
        .ingest_message(
            "alice",
            "shop@example.com",
            "alice+shop@example.org",
            &raw,
            t0 + 20,
        )
        .unwrap();
    let (view, msgs) = store.get_inbox("111111", "alice+shop", t0 + 30).unwrap();
    assert_eq!(view.local_part, "alice");
    assert_eq!(msgs.len(), 1);
    assert!(matches!(
        store.get_inbox("222222", "alice+shop", t0 + 30),
        Err(StoreError::LockedByOther)
    ));

    // Per-address eviction on unlocked inboxes prefers soonest-expiring (expires_at ASC),
    // protecting extended messages, while locked/owned inboxes refuse (StorageFull) instead of evicting.
    let (m1, _) = store
        .ingest_message("evictbox", "a@b.test", "evictbox@example.org", &raw, t0)
        .unwrap();
    // Extend m1 well beyond m2's natural expiry
    store.read_message("111111", &m1, None, t0 + 10).unwrap();
    store
        .extend_message("111111", &m1, None, t0 + 3600)
        .unwrap(); // expires at t0 + 25h
    let (m2, _) = store
        .ingest_message(
            "evictbox",
            "a@b.test",
            "evictbox@example.org",
            &raw,
            t0 + 60,
        )
        .unwrap(); // expires at t0 + 24h + 60s (< m1's extended expiry)
    let (m3, _) = store
        .ingest_message(
            "evictbox",
            "a@b.test",
            "evictbox@example.org",
            &raw,
            t0 + 120,
        )
        .unwrap();
    let (_, remaining) = store.get_inbox("111111", "evictbox", t0 + 180).unwrap();
    let ids: Vec<&str> = remaining.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids.len(), 2);
    assert!(
        ids.contains(&m1.as_str()),
        "extended m1 must survive eviction"
    );
    assert!(ids.contains(&m3.as_str()));
    assert!(
        !ids.contains(&m2.as_str()),
        "soonest-expiring m2 should be evicted"
    );

    // Once locked, the inbox refuses further mail instead of evicting the owner's messages.
    store
        .lock_address("111111", "Alice", "evictbox", None, t0 + 185)
        .unwrap();
    assert!(matches!(
        store.ingest_message(
            "evictbox",
            "spam@b.test",
            "evictbox@example.org",
            &raw,
            t0 + 190,
        ),
        Err(StoreError::StorageFull)
    ));

    // Cannot delete reserved or ownerless catch-all addresses
    store
        .ingest_message(
            "publicbox",
            "a@b.test",
            "publicbox@example.org",
            &raw,
            t0 + 200,
        )
        .unwrap();
    assert!(matches!(
        store.delete_address("222222", "publicbox", None, t0 + 210),
        Err(StoreError::OwnerRequired)
    ));
    assert!(matches!(
        store.delete_address("222222", "postmaster", None, t0 + 210),
        Err(StoreError::ReservedLocalPart(_))
    ));

    // H2 & Release "alice" => tombstoned; mail to "alice" & "alice+bank" blackholed,
    // and Bob cannot lock "alice+bank" during the 90-day cooldown
    store
        .delete_address("111111", "alice", None, t0 + 300)
        .unwrap();
    assert!(matches!(
        store.resolve_delivery_plan("alice", t0 + 400).unwrap(),
        DeliveryPlan::Blackhole
    ));
    assert!(matches!(
        store.resolve_delivery_plan("alice+bank", t0 + 400).unwrap(),
        DeliveryPlan::Blackhole
    ));
    assert!(matches!(
        store.lock_address("222222", "Bob", "alice+bank", None, t0 + 400),
        Err(StoreError::Tombstoned)
    ));
}

#[test]
fn settings_blank_string_does_not_wipe_saved_email() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;

    let s1 = store
        .update_user_settings(
            "111111",
            Some("alice@gmail.com".to_string()),
            false,
            None,
            false,
            t0,
        )
        .unwrap();
    assert_eq!(s1.default_forward_email.as_deref(), Some("alice@gmail.com"));

    // Blank string without clear_email keeps existing email intact
    let s2 = store
        .update_user_settings(
            "111111",
            Some("   ".to_string()),
            false,
            None,
            false,
            t0 + 1,
        )
        .unwrap();
    assert_eq!(s2.default_forward_email.as_deref(), Some("alice@gmail.com"));

    // Explicit clear_email=true clears it
    let s3 = store
        .update_user_settings("111111", None, true, None, false, t0 + 2)
        .unwrap();
    assert!(s3.default_forward_email.is_none());

    // Same contract for per-address email override
    store
        .create_permanent_address("111111", "Alice", Some("slot1"), "short", t0 + 3)
        .unwrap();
    verify_email_for_test(&store, "111111", "override@gmail.com", t0 + 3);
    let a1 = store
        .update_address_forwarding(
            "111111",
            "slot1",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: None,
                forward_email_override: Some("override@gmail.com".to_string()),
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            t0 + 4,
        )
        .unwrap();
    assert_eq!(
        a1.forward_email_override.as_deref(),
        Some("override@gmail.com")
    );

    let a2 = store
        .update_address_forwarding(
            "111111",
            "slot1",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: None,
                forward_email_override: Some("".to_string()),
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            t0 + 5,
        )
        .unwrap();
    assert_eq!(
        a2.forward_email_override.as_deref(),
        Some("override@gmail.com")
    );

    let a3 = store
        .update_address_forwarding(
            "111111",
            "slot1",
            ForwardingPatch {
                forward_email_enabled: Some(false),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: None,
                forward_email_override: None,
                clear_email_override: true,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            t0 + 6,
        )
        .unwrap();
    assert!(a3.forward_email_override.is_none());
}

#[test]
fn non_ascii_attachment_subject_and_null_sender_forward_email_builds_cleanly() {
    let parts = ForwardParts {
        header_from: "".to_string(), // null-sender bounce
        reply_to: None,
        subject: "Reçu d'été 🎉".to_string(),
        text_body: Some("Voici votre facture.".to_string()),
        html_body: Some("<p>Voici votre facture.</p>".to_string()),
        attachments: vec![AttachmentData {
            filename: "facture-été-€2026.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            bytes: b"%PDF-1.4 fake pdf bytes".to_vec(),
        }],
    };

    let msg = forward::build_forwarded_email(
        "forward@fwd.example.org",
        "alice@gmail.com",
        "perm1@example.org",
        &parts,
        "example.org",
    )
    .expect("non-ASCII attachment filename must build cleanly");

    let wire = String::from_utf8(msg.formatted()).unwrap();
    assert!(wire.contains("From: \"Email Proxy\" <forward@fwd.example.org>"));
    assert!(wire.contains("X-Email-Proxy-Forwarded: 1"));
    assert!(wire.contains("filename*=UTF-8''facture%2D%C3%A9t%C3%A9"));
    assert!(
        !wire.contains(" (via Email Proxy)"),
        "empty sender must not emit leading-space display name"
    );
    assert!(
        !wire.contains("X-Original-From:"),
        "empty original From must omit X-Original-From"
    );

    // Non-empty original From is surfaced in the From display name AND X-Original-From
    let parts_with_from = ForwardParts {
        header_from: "Spoofed Admin <attacker@evil.example>".to_string(),
        ..parts
    };
    let msg2 = forward::build_forwarded_email(
        "forward@fwd.example.org",
        "alice@gmail.com",
        "perm1@example.org",
        &parts_with_from,
        "example.org",
    )
    .unwrap();
    let wire2 = String::from_utf8(msg2.formatted()).unwrap();
    // lettre RFC-2047-encodes the display name (it contains '<'/'>'); decode it back
    let from_block = wire2
        .lines()
        .skip_while(|l| !l.starts_with("From:"))
        .take_while(|l| l.starts_with("From:") || l.starts_with(' '))
        .collect::<String>();
    let encoded: String = from_block
        .strip_prefix("From: ")
        .and_then(|r| r.strip_suffix(" <forward@fwd.example.org>"))
        .expect("From block shape")
        .replace("=?utf-8?b?", "")
        .replace("?=", "")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .expect("valid base64 display name"),
    )
    .expect("utf-8 display name");
    assert_eq!(
        decoded, "Email Proxy - Spoofed Admin <attacker@evil.example>",
        "original sender must appear in the From display name"
    );
    assert!(wire2.contains("<forward@fwd.example.org>"));
    assert!(wire2.contains("X-Original-From: Spoofed Admin <attacker@evil.example>"));
}

async fn spawn_mock_smtp_relay(
    should_accept: Arc<AtomicBool>,
    received: Arc<std::sync::Mutex<Vec<String>>>,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let accept = should_accept.clone();
            let rec = received.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let _ = reader
                    .get_mut()
                    .write_all(b"220 mock.relay ESMTP\r\n")
                    .await;
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let upper = line.trim().to_ascii_uppercase();
                    if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                        let _ = reader.get_mut().write_all(b"250 mock.relay\r\n").await;
                    } else if upper.starts_with("MAIL")
                        || upper.starts_with("RCPT")
                        || upper.starts_with("RSET")
                        || upper.starts_with("NOOP")
                    {
                        let _ = reader.get_mut().write_all(b"250 Ok\r\n").await;
                    } else if upper == "DATA" {
                        let _ = reader.get_mut().write_all(b"354 End with .\r\n").await;
                        let mut body = String::new();
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if line == ".\r\n" {
                                break;
                            }
                            body.push_str(&line);
                        }
                        if accept.load(std::sync::atomic::Ordering::Relaxed) {
                            rec.lock().unwrap().push(body);
                            let _ = reader.get_mut().write_all(b"250 2.0.0 Accepted\r\n").await;
                        } else {
                            let _ = reader
                                .get_mut()
                                .write_all(b"550 5.0.0 Simulated relay failure\r\n")
                                .await;
                        }
                    } else if upper == "QUIT" {
                        let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    } else {
                        let _ = reader.get_mut().write_all(b"500 Unknown\r\n").await;
                    }
                }
            });
        }
    });
    addr
}

async fn send_smtp_message(
    addr: std::net::SocketAddr,
    from: &str,
    rcpts: &[&str],
    body: &str,
) -> String {
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    reader
        .get_mut()
        .write_all(b"EHLO sender.test\r\n")
        .await
        .unwrap();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }
    reader
        .get_mut()
        .write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    for rcpt in rcpts {
        reader
            .get_mut()
            .write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));
    }

    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    reader
        .get_mut()
        .write_all(format!("{body}\r\n.\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let data_reply = line.clone();

    let _ = reader.get_mut().write_all(b"QUIT\r\n").await;
    data_reply
}

#[tokio::test]
async fn end_to_end_no_store_forward_spill_dedupe_and_quota_race() {
    let dir = TempDir::new().unwrap();
    let relay_accept = Arc::new(AtomicBool::new(true));
    let relay_received: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let relay_addr = spawn_mock_smtp_relay(relay_accept.clone(), relay_received.clone()).await;

    let mut cfg = (*test_config(&dir)).clone();
    cfg.max_relay_emails_per_user_per_day = 2;
    cfg.smtp_relay = Some(SmtpRelayConfig {
        host: "127.0.0.1".to_string(),
        port: relay_addr.port(),
        username: String::new(),
        password: String::new(),
        from: "forward@fwd.example.org".to_string(),
        tls_mode: "none".to_string(),
    });
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, mut events_rx) = broadcast::channel::<MailEvent>(32);

    let now = Store::now_secs();
    store
        .update_user_settings(
            "111111",
            Some("alice@gmail.com".to_string()),
            false,
            None,
            false,
            now,
        )
        .unwrap();
    verify_email_for_test(&store, "111111", "alice@gmail.com", now);
    for slot in ["perm1", "perm2"] {
        store
            .create_permanent_address("111111", "Alice", Some(slot), "short", now)
            .unwrap();
        store
            .update_address_forwarding(
                "111111",
                slot,
                ForwardingPatch {
                    forward_email_enabled: Some(true),
                    forward_webhook_enabled: Some(false),
                    forward_keep_copy: Some(false),
                    forward_email_override: None,
                    clear_email_override: false,
                    forward_webhook_override: None,
                    clear_webhook_override: false,
                },
                None,
                now,
            )
            .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = listener.local_addr().unwrap();
    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    let srv_events = events_tx.clone();
    let srv_fwd = forwarder.clone();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, srv_cfg, srv_store, tls, srv_events, srv_fwd).await;
    });

    // 1. Direct no-store forward with duplicate routed aliases (`perm1+a` & `perm1+b`) -> deduped to 1 send, 0 stored!
    let mail1 = "From: Shop <shop@example.com>\r\nTo: perm1@example.org\r\nSubject: Direct Forward\r\n\r\nHello direct!";
    let reply1 = send_smtp_message(
        smtp_addr,
        "shop@example.com",
        &["perm1+a@example.org", "perm1+b@example.org"],
        mail1,
    )
    .await;
    assert!(reply1.starts_with("250 "));
    assert_eq!(relay_received.lock().unwrap().len(), 1);
    let (_, msgs_p1) = store
        .get_inbox("111111", "perm1", Store::now_secs())
        .unwrap();
    assert!(
        msgs_p1.is_empty(),
        "permanent direct-forward must not store on success"
    );
    let ev1 = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev1.kind, MailEventKind::Forwarded);
    assert_eq!(ev1.local_part, "perm1");
    assert_eq!(
        store
            .get_user_settings("111111", Store::now_secs())
            .unwrap()
            .daily_relay_used,
        1
    );

    // 2. Relay rejects with 550 -> spill-to-store fallback + quota refunded!
    relay_accept.store(false, std::sync::atomic::Ordering::Relaxed);
    let mail2 = "From: Bank <bank@example.com>\r\nTo: perm1@example.org\r\nSubject: Spill Fallback\r\n\r\nMust not be lost!";
    let reply2 =
        send_smtp_message(smtp_addr, "bank@example.com", &["perm1@example.org"], mail2).await;
    assert!(reply2.starts_with("250 "));
    let (view_p1, msgs_p1_spill) = store
        .get_inbox("111111", "perm1", Store::now_secs())
        .unwrap();
    assert_eq!(
        msgs_p1_spill.len(),
        1,
        "failed direct-forward must spill to permanent inbox"
    );
    assert_eq!(msgs_p1_spill[0].subject, "Spill Fallback");
    assert_eq!(
        view_p1.last_forward_error.as_deref(),
        Some("Email: SMTP relay error"),
        "raw relay response text must not leak into last_forward_error"
    );
    assert_eq!(
        store
            .get_user_settings("111111", Store::now_secs())
            .unwrap()
            .daily_relay_used,
        1,
        "failed relay send must refund reserved quota"
    );
    let ev2 = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev2.kind, MailEventKind::Mail);

    // 3. H1 + 1 quota remaining, ONE DATA addressed to TWO permanent slots (`perm1` and `perm2`).
    // Concurrent no-store tasks race on atomic reserve_relay_quota: exactly 1 forwards, 1 spills, quota == 2 (never 3)!
    relay_accept.store(true, std::sync::atomic::Ordering::Relaxed);
    let mail3 =
        "From: News <news@example.com>\r\nTo: both@example.org\r\nSubject: Quota Race\r\n\r\nBody";
    let reply3 = send_smtp_message(
        smtp_addr,
        "news@example.com",
        &["perm1@example.org", "perm2@example.org"],
        mail3,
    )
    .await;
    assert!(reply3.starts_with("250 "));
    assert_eq!(
        relay_received.lock().unwrap().len(),
        2,
        "only 1 additional relay email allowed before hitting daily limit 2"
    );
    assert_eq!(
        store
            .get_user_settings("111111", Store::now_secs())
            .unwrap()
            .daily_relay_used,
        2
    );
    let (_, m_p1_after) = store
        .get_inbox("111111", "perm1", Store::now_secs())
        .unwrap();
    let (_, m_p2_after) = store
        .get_inbox("111111", "perm2", Store::now_secs())
        .unwrap();
    // perm1 already had 1 spilled msg; between perm1 and perm2 exactly 1 more spilled due to quota exhaustion
    assert_eq!(m_p1_after.len() + m_p2_after.len(), 2);

    // 4. POST /api/settings/test with target=email respects daily relay quota -> 429!
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));
    let test_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/settings/test")
                .header("x-auth-user", "111111")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target":"email"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(test_resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn forward_keep_copy_vs_delete_option_and_default_sender() {
    let dir = TempDir::new().unwrap();
    let relay_accept = Arc::new(AtomicBool::new(true));
    let relay_received: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let relay_addr = spawn_mock_smtp_relay(relay_accept, relay_received.clone()).await;

    let mut cfg = (*test_config(&dir)).clone();
    assert_eq!(cfg.default_relay_from(), "forward@example.org");
    cfg.smtp_relay = Some(SmtpRelayConfig {
        host: "127.0.0.1".to_string(),
        port: relay_addr.port(),
        username: String::new(),
        password: String::new(),
        from: cfg.default_relay_from(),
        tls_mode: "none".to_string(),
    });
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);

    let now = Store::now_secs();
    let settings = store
        .update_user_settings(
            "111111",
            Some("alice@gmail.com".to_string()),
            false,
            None,
            false,
            now,
        )
        .unwrap();
    assert_eq!(settings.relay_from, "forward@example.org");
    verify_email_for_test(&store, "111111", "alice@gmail.com", now);

    // 1. Permanent address configured with forward_keep_copy = true (keep copy with 7d/24h TTL + forward!)
    let perm_keep = store
        .create_permanent_address("111111", "Alice", Some("permkeep"), "short", now)
        .unwrap();
    assert!(
        !perm_keep.forward_keep_copy,
        "permanent defaults to forward & delete (no copy)"
    );
    let perm_keep = store
        .update_address_forwarding(
            "111111",
            "permkeep",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: Some(true),
                forward_email_override: None,
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            now,
        )
        .unwrap();
    assert!(perm_keep.forward_keep_copy);

    // 2. Temporary locked address configured with forward_keep_copy = false (forward & delete, no copy!)
    let temp_del = store
        .lock_address("111111", "Alice", "tempdel", None, now)
        .unwrap();
    assert!(
        temp_del.forward_keep_copy,
        "temp locked defaults to keep copy"
    );
    let temp_del = store
        .update_address_forwarding(
            "111111",
            "tempdel",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: Some(false),
                forward_email_override: None,
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            now,
        )
        .unwrap();
    assert!(!temp_del.forward_keep_copy);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = listener.local_addr().unwrap();
    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    let srv_events = events_tx.clone();
    let srv_fwd = forwarder.clone();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, srv_cfg, srv_store, tls, srv_events, srv_fwd).await;
    });

    // Send to permkeep (keep copy) + tempdel (no copy)
    let raw = "From: Sender <s@example.com>\r\nSubject: Copy Option Test\r\n\r\nBody text";
    let reply = send_smtp_message(
        smtp_addr,
        "s@example.com",
        &["permkeep@example.org", "tempdel@example.org"],
        raw,
    )
    .await;
    assert!(reply.starts_with("250 "));

    // Give background forward for permkeep a moment to finish
    for _ in 0..20 {
        if relay_received.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let rec = relay_received.lock().unwrap();
    assert_eq!(
        rec.len(),
        2,
        "both addresses should have forwarded via SMTP relay"
    );
    assert!(rec.iter().all(|m| m.contains("forward@example.org")));

    // permkeep kept a copy with 7d unread TTL
    let (_, perm_msgs) = store
        .get_inbox("111111", "permkeep", Store::now_secs())
        .unwrap();
    assert_eq!(perm_msgs.len(), 1);
    assert_eq!(perm_msgs[0].unread_ttl_secs, 7 * 86400);

    // tempdel kept NO copy on server
    let (_, temp_msgs) = store
        .get_inbox("111111", "tempdel", Store::now_secs())
        .unwrap();
    assert!(
        temp_msgs.is_empty(),
        "temp locked with forward_keep_copy=false must not keep copy"
    );
}

#[test]
fn ingest_rejects_tombstone_cooldown_race_and_cleans_blob() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let now = 1_750_000_000;

    store
        .create_permanent_address("111111", "Alice", Some("raceperm"), "short", now)
        .unwrap();

    // Plan resolved before deletion
    let plan = store.resolve_delivery_plan("raceperm", now).unwrap();
    assert!(matches!(plan, DeliveryPlan::Deliver { .. }));

    // Delete creates tombstone cooldown
    store
        .delete_address("111111", "raceperm", None, now)
        .unwrap();

    // In-flight ingest for exact local_part AND base+tag must both return Tombstoned
    let raw = b"From: a@example.com\r\nSubject: Race\r\n\r\nhello";
    let summary = mime::parse_summary(raw, "a@example.com", "raceperm@example.org");
    let err_exact = store
        .ingest_parsed_message(
            "raceperm",
            "a@example.com",
            "raceperm@example.org",
            raw,
            &summary,
            now,
        )
        .unwrap_err();
    assert!(matches!(err_exact, StoreError::Tombstoned));

    let summary_tag = mime::parse_summary(raw, "a@example.com", "raceperm+tag@example.org");
    let err_tag = store
        .ingest_parsed_message(
            "raceperm+tag",
            "a@example.com",
            "raceperm+tag@example.org",
            raw,
            &summary_tag,
            now,
        )
        .unwrap_err();
    assert!(matches!(err_tag, StoreError::Tombstoned));

    // Verify no address row was recreated
    let conn = rusqlite::Connection::open(cfg.db_path()).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM addresses WHERE local_part IN ('raceperm', 'raceperm+tag')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0, "tombstoned address must not be recreated");

    // Verify pre-written blob files were removed from disk
    let blobs: Vec<_> = std::fs::read_dir(cfg.blobs_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        blobs.is_empty(),
        "blobs dir must be empty after Tombstoned ingest"
    );
}

#[test]
fn smtp_select_data_reply_buckets() {
    use crate::smtp::{RcptDeliveryOutcome::*, select_data_reply};

    assert_eq!(
        select_data_reply(&[Delivered]),
        ("250 2.0.0 Ok: queued", false)
    );
    assert_eq!(
        select_data_reply(&[Discarded]),
        ("250 2.0.0 Ok: queued", false)
    );
    assert_eq!(
        select_data_reply(&[Delivered, Discarded]),
        ("250 2.0.0 Ok: queued", false)
    );
    assert_eq!(
        select_data_reply(&[Delivered, StorageFull]),
        ("452 4.3.1 Insufficient system storage", true)
    );
    assert_eq!(
        select_data_reply(&[Delivered, TempFailure]),
        ("451 4.3.0 Temporary local storage failure", true)
    );
    assert_eq!(
        select_data_reply(&[Delivered, StorageFull, TempFailure]),
        ("451 4.3.0 Temporary local storage failure", true)
    );
    assert_eq!(
        select_data_reply(&[StorageFull]),
        ("452 4.3.1 Insufficient system storage", false)
    );
    assert_eq!(
        select_data_reply(&[Discarded, StorageFull]),
        ("452 4.3.1 Insufficient system storage", false)
    );
    assert_eq!(
        select_data_reply(&[TempFailure]),
        ("451 4.3.0 Temporary local storage failure", false)
    );
    assert_eq!(
        select_data_reply(&[StorageFull, TempFailure]),
        ("451 4.3.0 Temporary local storage failure", false)
    );
    assert_eq!(
        select_data_reply(&[Discarded, TempFailure]),
        ("451 4.3.0 Temporary local storage failure", false)
    );
}

#[test]
fn deny_by_default_for_owned_without_lock_or_permanent() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let now = 1_750_000_000;

    // Hand-insert a malformed address row: owner_id IS NOT NULL, locked_until IS NULL, is_permanent = 0
    {
        let conn = rusqlite::Connection::open(cfg.db_path()).unwrap();
        conn.execute(
            "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy)
             VALUES ('brokenowned', '111111', 'Alice', ?1, ?1, NULL, 0, 0, 1)",
            rusqlite::params![now],
        )
        .unwrap();
    }

    let raw = b"From: sender@example.com\r\nSubject: Secret\r\n\r\nSensitive body";
    let (msg_id, _) = store
        .ingest_message(
            "brokenowned",
            "sender@example.com",
            "brokenowned@example.org",
            raw,
            now,
        )
        .unwrap();

    // Non-owner must be denied across all 5 read/write/list paths
    assert!(matches!(
        store.get_inbox("222222", "brokenowned", now),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.read_message("222222", &msg_id, None, now),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.get_raw_message_encoded("222222", &msg_id, true, None, now),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.extend_message("222222", &msg_id, None, now),
        Err(StoreError::LockedByOther)
    ));
    assert!(matches!(
        store.delete_message("222222", &msg_id, None, now),
        Err(StoreError::LockedByOther)
    ));
}

#[test]
fn sweep_orphan_scan_respects_pending_blobs_and_live_messages() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let now = 1_750_000_000;
    let old_mtime = std::time::SystemTime::now() - Duration::from_secs(300);

    // (3) Live message blob (backdated past grace period) must NOT be deleted
    let (live_id, _) = store
        .ingest_message(
            "livebox",
            "s@example.com",
            "livebox@example.org",
            b"From: s@example.com\r\nSubject: Live\r\n\r\nhi",
            now,
        )
        .unwrap();
    let live_path = cfg.blobs_dir().join(format!("{live_id}.eml"));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&live_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    // (1) Orphan .eml and orphan .tmp-* files older than grace MUST be deleted
    let orphan_id = uuid::Uuid::now_v7().to_string();
    let orphan_eml = cfg.blobs_dir().join(format!("{orphan_id}.eml"));
    std::fs::write(&orphan_eml, b"orphan").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&orphan_eml)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let orphan_tmp = cfg.blobs_dir().join(format!(
        ".tmp-{}-{}",
        uuid::Uuid::now_v7(),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&orphan_tmp, b"orphan-tmp").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&orphan_tmp)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    // (2) pending_blobs-registered id (absent from DB, older than grace) must NOT be deleted
    // covering both final .eml and .tmp-{msg_id}-{uuid}
    let pending_id = uuid::Uuid::now_v7().to_string();
    let pending_guard = store.track_pending_blob(&pending_id);
    let pending_eml = cfg.blobs_dir().join(format!("{pending_id}.eml"));
    std::fs::write(&pending_eml, b"pending-eml").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&pending_eml)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let pending_tmp = cfg
        .blobs_dir()
        .join(format!(".tmp-{}-{}", pending_id, uuid::Uuid::new_v4()));
    std::fs::write(&pending_tmp, b"pending-tmp").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&pending_tmp)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let stats = store.sweep(now, 120, true).unwrap();
    assert_eq!(
        stats.orphan_blobs, 2,
        "only the two unpending orphans should be deleted"
    );
    assert!(!orphan_eml.exists(), "orphan .eml must be deleted");
    assert!(!orphan_tmp.exists(), "orphan .tmp must be deleted");
    assert!(pending_eml.exists(), "pending .eml must NOT be deleted");
    assert!(pending_tmp.exists(), "pending .tmp must NOT be deleted");
    assert!(live_path.exists(), "live message blob must NOT be deleted");

    // Dropping the guard releases the pending protection; next sweep reaps them
    drop(pending_guard);
    let stats2 = store.sweep(now, 120, true).unwrap();
    assert_eq!(stats2.orphan_blobs, 2);
    assert!(!pending_eml.exists());
    assert!(!pending_tmp.exists());
    assert!(live_path.exists());
}

#[test]
fn relay_quota_cross_midnight_refund_and_sync_drop() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();

    // 23:59:00 UTC on day 20000 and 00:01:00 UTC on day 20001
    let t_before = 20_000 * 86_400 + 86_340;
    let t_after = 20_001 * 86_400 + 60;

    let day_before = store
        .reserve_relay_quota("111111", t_before)
        .unwrap()
        .unwrap();
    let day_after = store
        .reserve_relay_quota("111111", t_after)
        .unwrap()
        .unwrap();
    assert_ne!(day_before, day_after);
    assert_eq!(
        store
            .get_user_settings("111111", t_before)
            .unwrap()
            .daily_relay_used,
        1
    );
    assert_eq!(
        store
            .get_user_settings("111111", t_after)
            .unwrap()
            .daily_relay_used,
        1
    );

    // Refunding with original day_key refunds the previous day, leaving the new day untouched
    store.refund_relay_quota("111111", day_before);
    assert_eq!(
        store
            .get_user_settings("111111", t_before)
            .unwrap()
            .daily_relay_used,
        0
    );
    assert_eq!(
        store
            .get_user_settings("111111", t_after)
            .unwrap()
            .daily_relay_used,
        1
    );

    // QuotaGuard dropped outside a tokio runtime falls back to synchronous refund
    let day_sync = store
        .reserve_relay_quota("111111", t_before)
        .unwrap()
        .unwrap();
    assert_eq!(
        store
            .get_user_settings("111111", t_before)
            .unwrap()
            .daily_relay_used,
        1
    );
    {
        let _guard = crate::store::QuotaGuard::new(store.clone(), "111111".to_string(), day_sync);
    }
    assert_eq!(
        store
            .get_user_settings("111111", t_before)
            .unwrap()
            .daily_relay_used,
        0
    );
}

#[tokio::test]
async fn relay_quota_guard_refunds_when_deliver_future_cancelled_mid_send() {
    let dir = TempDir::new().unwrap();

    // Hanging mock SMTP relay that accepts TCP and stalls forever
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = relay_listener.accept().await {
            held.push(stream);
        }
    });

    let mut cfg = (*test_config(&dir)).clone();
    cfg.max_relay_emails_per_user_per_day = 5;
    cfg.smtp_relay = Some(SmtpRelayConfig {
        host: "127.0.0.1".to_string(),
        port: relay_addr.port(),
        username: String::new(),
        password: String::new(),
        from: "forward@example.org".to_string(),
        tls_mode: "none".to_string(),
    });
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let now = 20_000 * 86_400 + 3600;
    verify_email_for_test(&store, "111111", "alice@gmail.com", now);
    let raw = b"From: sender@example.com\r\nSubject: Slow\r\n\r\nhello";

    // Cancel deliver() mid-send while QuotaGuard is armed
    let res = tokio::time::timeout(
        Duration::from_millis(150),
        forwarder.deliver(
            &store,
            now,
            "111111",
            "perm@example.org",
            "sender@example.com",
            true,
            true,
            true,
            Some("alice@gmail.com"),
            false,
            None,
            Arc::new(raw.to_vec()),
        ),
    )
    .await;
    assert!(res.is_err(), "deliver should be cancelled by timeout");

    // Wait briefly for Drop's spawn_blocking refund to land
    for _ in 0..30 {
        if store
            .get_user_settings("111111", now)
            .unwrap()
            .daily_relay_used
            == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        store
            .get_user_settings("111111", now)
            .unwrap()
            .daily_relay_used,
        0,
        "cancelled deliver() must refund reserved relay quota via QuotaGuard::drop"
    );
}

#[tokio::test]
async fn smtp_conformance_replies_and_open_transaction_preservation() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = listener.local_addr().unwrap();
    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, srv_cfg, srv_store, tls, events_tx, forwarder).await;
    });

    let stream = TcpStream::connect(smtp_addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    reader
        .get_mut()
        .write_all(b"EHLO client.test\r\n")
        .await
        .unwrap();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }

    // 1. Empty command line -> 500 5.5.2 Empty command
    reader.get_mut().write_all(b"\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim_end(), "500 5.5.2 Empty command");

    // 2. Unknown verb -> 500 5.5.2 Command not recognized
    reader
        .get_mut()
        .write_all(b"FROBNICATE foo\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim_end(), "500 5.5.2 Command not recognized");

    // Known-but-disabled command -> 502
    reader.get_mut().write_all(b"EXPN list\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim_end(), "502 5.5.1 Command not implemented");

    // 3. VRFY -> 252 2.0.0 Cannot VRFY user, but will accept message
    reader.get_mut().write_all(b"VRFY alice\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(
        line.trim_end(),
        "252 2.0.0 Cannot VRFY user, but will accept message"
    );

    // Open a transaction
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<orig@example.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    // 4. Relaying denied -> 550 5.7.1 Relaying denied
    reader
        .get_mut()
        .write_all(b"RCPT TO:<someone@other-domain.example>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim_end(), "550 5.7.1 Relaying denied");

    // Valid recipient
    reader
        .get_mut()
        .write_all(b"RCPT TO:<conftest@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    // 5. Duplicate MAIL FROM while transaction open -> 503 5.5.1 Sender already specified,
    // without clearing existing mail_from / rcpt_to state
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<other@example.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim_end(), "503 5.5.1 Sender already specified");

    // DATA still succeeds using the original mail_from and rcpt_to!
    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    reader
        .get_mut()
        .write_all(b"Subject: Kept State\r\n\r\nBody\r\n.\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    let _ = reader.get_mut().write_all(b"QUIT\r\n").await;

    let (_, msgs) = store
        .get_inbox("111111", "conftest", Store::now_secs())
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].envelope_from, "orig@example.com");
}

#[tokio::test]
async fn internal_auth_token_enforcement() {
    let dir = TempDir::new().unwrap();

    // 1. Unset token: behaves as before (no X-Internal-Auth header needed)
    let cfg_unset = test_config(&dir);
    let store = Store::open(cfg_unset.clone()).unwrap();
    let forwarder = Forwarder::new(cfg_unset.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app_unset = http::router(AppState::new(
        cfg_unset,
        store.clone(),
        forwarder.clone(),
        events_tx.clone(),
        Arc::new(AtomicBool::new(true)),
    ));

    for uri in ["/", "/app.js", "/app.css", "/api/me"] {
        let resp = app_unset
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("x-auth-user", "111111")
                    .header("x-auth-name", "Alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "unset token should allow {uri}"
        );
    }

    // 2. Set token: missing or wrong X-Internal-Auth -> 401; valid -> 200
    let mut cfg_set = (*test_config(&dir)).clone();
    cfg_set.internal_auth_token = Some("deadbeef0123456789abcdef".to_string());
    let cfg_set = Arc::new(cfg_set);
    let app_set = http::router(AppState::new(
        cfg_set,
        store,
        forwarder,
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    for uri in ["/", "/app.js", "/app.css", "/api/me"] {
        // Missing header -> 401
        let resp_missing = app_set
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("x-auth-user", "111111")
                    .header("x-auth-name", "Alice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp_missing.status(),
            StatusCode::UNAUTHORIZED,
            "missing token must 401 on {uri}"
        );

        // Wrong header (same length) -> 401
        let resp_wrong = app_set
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("x-auth-user", "111111")
                    .header("x-auth-name", "Alice")
                    .header("x-internal-auth", "deadbeef0123456789abcde0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp_wrong.status(),
            StatusCode::UNAUTHORIZED,
            "wrong token must 401 on {uri}"
        );

        // Valid header -> 200
        let resp_valid = app_set
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("x-auth-user", "111111")
                    .header("x-auth-name", "Alice")
                    .header("x-internal-auth", "deadbeef0123456789abcdef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp_valid.status(),
            StatusCode::OK,
            "valid token must 200 on {uri}"
        );
    }
}

#[test]
fn dashboard_csp_disallows_plaintext_http() {
    assert!(!http::DASHBOARD_CSP.contains("http:"));
    assert!(http::DASHBOARD_CSP.contains("img-src 'self' data: https:;"));
}

#[tokio::test]
async fn auth_mode_none_allows_all_requests_without_headers() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    let cfg = Arc::new(cfg);
    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    for uri in ["/", "/app.js", "/app.css", "/api/me"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "no-auth mode must allow {uri}"
        );
    }

    // When INTERNAL_AUTH_TOKEN is set, AUTH_MODE=none still enforces it.
    let mut cfg_token = (*test_config(&dir)).clone();
    cfg_token.auth.mode = AuthMode::None;
    cfg_token.internal_auth_token = Some("secret".to_string());
    let cfg_token = Arc::new(cfg_token);
    let app_token = http::router(AppState::new(
        cfg_token.clone(),
        store,
        Forwarder::new(cfg_token.clone()),
        broadcast::channel::<MailEvent>(16).0,
        Arc::new(AtomicBool::new(true)),
    ));

    // Missing header -> 401.
    let resp = app_token
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Wrong header -> 401.
    let resp = app_token
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-internal-auth", "wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Duplicated header -> 401.
    let resp = app_token
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-internal-auth", "secret")
                .header("x-internal-auth", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Exact matching header -> 200 with the anonymous identity.
    let resp = app_token
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-internal-auth", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let me: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["id"], "anonymous");
    assert_eq!(me["name"], "Anonymous");
}

#[tokio::test]
async fn auth_mode_none_custom_identity() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    cfg.auth.anonymous_user_id = "solo".to_string();
    cfg.auth.anonymous_user_name = "Local User".to_string();
    let cfg = Arc::new(cfg);
    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let me: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["id"], "solo");
    assert_eq!(me["name"], "Local User");
}

#[tokio::test]
async fn custom_auth_header_names() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.user_header = "X-Remote-User".to_string();
    cfg.auth.name_header = "X-Remote-Name".to_string();
    cfg.auth.internal_header = "X-Gateway-Secret".to_string();
    cfg.internal_auth_token = Some("topsecret".to_string());
    let cfg = Arc::new(cfg);
    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    // Legacy headers must no longer authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-auth-user", "111111")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Wrong custom internal header -> 401.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-remote-user", "111111")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Custom headers -> 200.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-remote-user", "111111")
                .header("x-remote-name", "Bob")
                .header("x-gateway-secret", "topsecret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let me: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["id"], "111111");
    assert_eq!(me["name"], "Bob");
}

#[tokio::test]
async fn generic_user_id_formats() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    // Keycloak `sub` UUID, email, username and numeric OAuth IDs are all valid.
    let keycloak_sub = "f81d4fae-7dec-11d0-a765-00a0c91e6bf6";
    for id in [keycloak_sub, "100001", "alice@example.org", "alice_s"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me")
                    .header("x-auth-user", id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "id '{id}' should be accepted"
        );
    }

    // Spaces, colons, empty values and overlong IDs must be rejected.
    for id in [
        "bad id",
        "a:b",
        "",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me")
                    .header("x-auth-user", id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "id '{id}' should be rejected"
        );
    }
}

#[test]
fn auth_config_validation() {
    let auth = AuthConfig {
        user_header: "Bad Header".to_string(),
        ..AuthConfig::default()
    };
    assert!(auth.validate().is_err());

    let auth = AuthConfig {
        anonymous_user_id: "bad id".to_string(),
        ..AuthConfig::default()
    };
    assert!(auth.validate().is_err());

    assert_eq!(AuthMode::parse("none"), Some(AuthMode::None));
    assert_eq!(AuthMode::parse("HEADER"), Some(AuthMode::Header));
    assert_eq!(AuthMode::parse("gateway"), None);
    assert_eq!(AuthMode::parse("off"), None);
    assert_eq!(AuthMode::parse("bogus"), None);
}

#[tokio::test]
async fn csrf_accepts_http_origin_matching_host_in_none_mode() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    let cfg = Arc::new(cfg);
    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    // Browser at http://127.0.0.1:PORT sends Origin: http://127.0.0.1:PORT on
    // non-GET requests; the Host-derived origin must match under both schemes.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/addresses/generate")
                .header("host", "127.0.0.1:18025")
                .header("origin", "http://127.0.0.1:18025")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "http Origin matching Host must be accepted in none mode"
    );

    // A cross-origin Origin that matches neither PUBLIC_ORIGIN nor Host is still 403.
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/addresses/generate")
                .header("host", "127.0.0.1:18025")
                .header("origin", "https://evil.example.net")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn duplicate_identity_headers_are_rejected() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    let req = Request::builder()
        .uri("/api/me")
        .header("x-auth-user", "111111")
        .header("x-auth-user", "222222")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "duplicate user header must be rejected"
    );
}

#[tokio::test]
async fn display_name_is_capped_at_128_chars() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store,
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));
    let long_name = "A".repeat(200);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-auth-user", "111111")
                .header("x-auth-name", &long_name)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let me: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["name"].as_str().unwrap().chars().count(), 128);
}

#[test]
fn storage_stats_counters_never_drift() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.max_messages_per_address = 2; // force per-address eviction
    cfg.max_bytes_per_address = 8 * 1024 * 1024;
    let store = Store::open(Arc::new(cfg)).unwrap();
    let t0 = 1_700_000_000;
    let raw = sample_raw_mail("Stats", "<p>counters</p>");
    let check = |store: &Store| {
        let stats = store.storage_totals().unwrap();
        let truth = store.table_message_totals();
        assert_eq!(stats, truth, "storage_stats must match the message table");
    };

    // Ingest + per-address eviction
    store
        .ingest_message(
            "counter-box",
            "a@b.test",
            "counter-box@example.org",
            &raw,
            t0,
        )
        .unwrap();
    store
        .ingest_message(
            "counter-box",
            "a@b.test",
            "counter-box@example.org",
            &raw,
            t0 + 1,
        )
        .unwrap();
    check(&store);
    let (third, _) = store
        .ingest_message(
            "counter-box",
            "a@b.test",
            "counter-box@example.org",
            &raw,
            t0 + 2,
        )
        .unwrap();
    check(&store); // oldest evicted, still 2 live rows

    // Lock then delete the address (messages cascade-deleted; triggers must fire)
    store
        .lock_address("111111", "Tester", "counter-box", None, t0 + 3)
        .unwrap();
    store
        .delete_address("111111", "counter-box", None, t0 + 3)
        .unwrap();
    check(&store);

    // Janitor sweep (deletes)
    store
        .ingest_message(
            "other-box",
            "a@b.test",
            "other-box@example.org",
            &raw,
            t0 + 4,
        )
        .unwrap();
    store
        .ingest_message(
            "third-box",
            "a@b.test",
            "third-box@example.org",
            &raw,
            t0 + 5,
        )
        .unwrap();
    check(&store);
    let stats = store.sweep(t0 + 30 * 24 * 3600, 0, true).unwrap();
    assert!(stats.expired_messages >= 2);
    check(&store);
    assert_eq!(store.storage_totals().unwrap(), (0, 0));

    // Sanity: the evicted message id is not the one we later deleted
    assert_ne!(third, "");
}

#[tokio::test]
async fn auth_mode_none_password_lock_forwarding_end_to_end() {
    let dir = TempDir::new().unwrap();
    let relay_accept = Arc::new(AtomicBool::new(true));
    let relay_received: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let relay_addr = spawn_mock_smtp_relay(relay_accept, relay_received.clone()).await;

    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    cfg.smtp_relay = Some(SmtpRelayConfig {
        host: "127.0.0.1".to_string(),
        port: relay_addr.port(),
        username: String::new(),
        password: String::new(),
        from: cfg.default_relay_from(),
        tls_mode: "none".to_string(),
    });
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);
    let now = Store::now_secs();
    let anon = cfg.auth.anonymous_user_id.as_str();

    store
        .update_user_settings(
            anon,
            Some("default@gmail.com".to_string()),
            false,
            None,
            false,
            now,
        )
        .unwrap();

    // Password-locked address with email override and forward_keep_copy = false.
    let locked = store
        .lock_address(anon, "Anonymous", "pwfwd", Some("s3cret!pass"), now)
        .unwrap();
    assert!(locked.locked);
    assert!(locked.owned_by_me);

    verify_email_for_test(&store, anon, "override@gmail.com", now);
    let updated = store
        .update_address_forwarding(
            anon,
            "pwfwd",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: Some(false),
                forward_email_override: Some("override@gmail.com".to_string()),
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            Some("s3cret!pass"),
            now,
        )
        .unwrap();
    assert!(updated.owned_by_me);
    assert!(updated.forward_email_enabled);
    assert!(!updated.forward_keep_copy);
    assert_eq!(
        updated.forward_email_override.as_deref(),
        Some("override@gmail.com")
    );
    assert_eq!(
        updated.effective_forward_email.as_deref(),
        Some("override@gmail.com")
    );

    // Password gate is still enforced.
    assert!(matches!(
        store.get_inbox_with_password(anon, "pwfwd", None, now),
        Err(StoreError::PasswordRequired)
    ));
    assert!(matches!(
        store.get_inbox_with_password(anon, "pwfwd", Some("wrong"), now),
        Err(StoreError::WrongPassword)
    ));

    let (view, _) = store
        .get_inbox_with_password(anon, "pwfwd", Some("s3cret!pass"), now)
        .unwrap();
    assert!(view.owned_by_me);
    assert!(view.forward_email_enabled);
    assert!(!view.forward_keep_copy);
    assert_eq!(
        view.effective_forward_email.as_deref(),
        Some("override@gmail.com")
    );

    match store.resolve_delivery_plan("pwfwd", now).unwrap() {
        DeliveryPlan::Deliver {
            owner_id,
            no_store,
            forward_email_enabled,
            forward_email_target,
            ..
        } => {
            assert_eq!(owner_id, None);
            assert!(forward_email_enabled);
            assert_eq!(forward_email_target.as_deref(), Some("override@gmail.com"));
            assert!(no_store);
        }
        DeliveryPlan::Blackhole => panic!("expected Deliver plan"),
    }

    // Second password-locked address falls back to anonymous_user_id defaults.
    verify_email_for_test(&store, anon, "default@gmail.com", now);
    store
        .lock_address(anon, "Anonymous", "pwdef", Some("pass123456"), now)
        .unwrap();
    store
        .update_address_forwarding(
            anon,
            "pwdef",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: Some(true),
                forward_email_override: None,
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            Some("pass123456"),
            now,
        )
        .unwrap();
    match store.resolve_delivery_plan("pwdef", now).unwrap() {
        DeliveryPlan::Deliver {
            owner_id,
            no_store,
            forward_email_enabled,
            forward_email_target,
            ..
        } => {
            assert_eq!(owner_id, None);
            assert!(forward_email_enabled);
            assert_eq!(forward_email_target.as_deref(), Some("default@gmail.com"));
            assert!(!no_store);
        }
        DeliveryPlan::Blackhole => panic!("expected Deliver plan"),
    }

    // End-to-end SMTP delivery to pwfwd: forwarded via relay and not stored.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = listener.local_addr().unwrap();
    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    let srv_events = events_tx.clone();
    let srv_fwd = forwarder.clone();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, srv_cfg, srv_store, tls, srv_events, srv_fwd).await;
    });

    let raw = "From: Sender <s@example.com>\r\nSubject: None Mode Fwd\r\n\r\nBody text";
    let reply = send_smtp_message(smtp_addr, "s@example.com", &["pwfwd@example.org"], raw).await;
    assert!(reply.starts_with("250 "));

    let rec = relay_received.lock().unwrap();
    assert_eq!(rec.len(), 1);
    assert!(rec[0].contains("override@gmail.com"));
    drop(rec);

    // Relay quota is booked against the anonymous identity, not an empty owner.
    let settings = store.get_user_settings(anon, Store::now_secs()).unwrap();
    assert_eq!(settings.daily_relay_used, 1);

    let (_, msgs) = store
        .get_inbox_with_password(anon, "pwfwd", Some("s3cret!pass"), Store::now_secs())
        .unwrap();
    assert!(msgs.is_empty());
}

#[test]
fn auth_mode_none_password_lock_cap_enforced() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    cfg.max_locks_per_user = 3;
    let cfg = Arc::new(cfg);
    let store = Store::open(cfg.clone()).unwrap();
    let now = Store::now_secs();
    let anon = cfg.auth.anonymous_user_id.as_str();

    // 1. Existing unlocked address locked with password.
    let raw = sample_raw_mail("Hi", "<p>hi</p>");
    store
        .ingest_message("existing1", "a@b.test", "existing1@example.org", &raw, now)
        .unwrap();
    store
        .lock_address(anon, "Anonymous", "existing1", Some("pass123456"), now)
        .unwrap();

    // 2. Brand-new address locked with password.
    store
        .lock_address(anon, "Anonymous", "newlock1", Some("pass123456"), now)
        .unwrap();

    // 3. Generated address locked with password (hits cap 3/3).
    let generated = store
        .generate_address(anon, "Anonymous", "short", true, Some("pass123456"), now)
        .unwrap();
    assert!(generated.locked);

    // 4. All three creation paths now hit LockLimitReached.
    assert!(matches!(
        store.lock_address(anon, "Anonymous", "newlock2", Some("pass123456"), now),
        Err(StoreError::LockLimitReached)
    ));
    store
        .ingest_message("existing2", "a@b.test", "existing2@example.org", &raw, now)
        .unwrap();
    assert!(matches!(
        store.lock_address(anon, "Anonymous", "existing2", Some("pass123456"), now),
        Err(StoreError::LockLimitReached)
    ));
    assert!(matches!(
        store.generate_address(anon, "Anonymous", "short", true, Some("pass123456"), now),
        Err(StoreError::LockLimitReached)
    ));

    // Relocking an already-counted address must not double-count.
    store
        .lock_address(anon, "Anonymous", "newlock1", Some("pass123456"), now + 10)
        .unwrap();

    // Deleting one frees a slot.
    store
        .delete_address(anon, "newlock1", Some("pass123456"), now + 10)
        .unwrap();
    store
        .lock_address(anon, "Anonymous", "newlock2", Some("pass123456"), now + 10)
        .unwrap();
}

#[tokio::test]
async fn auth_mode_none_password_concurrency_is_bounded() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    cfg.max_password_concurrency = 2;
    cfg.max_locks_per_user = 20;
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        Forwarder::new(cfg.clone()),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    // 16 concurrent lock-with-password requests.
    let mut handles = Vec::new();
    for i in 0..16 {
        let app = app.clone();
        handles.push(tokio::spawn(async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/addresses/pwcap-{i}/lock"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"password":"secret-password"}"#))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }
    let peak_after_lock = store.password_concurrency_peak();
    assert!(peak_after_lock >= 1);
    assert!(
        peak_after_lock <= 2,
        "peak password concurrency {peak_after_lock} exceeded limit 2"
    );

    // 16 concurrent wrong-password verification requests across the 16 locked addresses.
    let mut verify_handles = Vec::new();
    for i in 0..16 {
        let app = app.clone();
        verify_handles.push(tokio::spawn(async move {
            app.oneshot(
                Request::builder()
                    .uri(format!("/api/addresses/pwcap-{i}"))
                    .header("x-inbox-password", "wrong-password")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }));
    }
    for h in verify_handles {
        assert_eq!(h.await.unwrap(), StatusCode::FORBIDDEN);
    }
    let peak_after_verify = store.password_concurrency_peak();
    assert!(
        peak_after_verify <= 2,
        "peak password concurrency {peak_after_verify} exceeded limit 2"
    );
}

#[test]
fn auth_mode_none_non_loopback_bind_guard() {
    let dir = TempDir::new().unwrap();

    for bind in [
        "127.0.0.1:18025",
        "127.0.1.1:8080",
        "[::1]:18025",
        "localhost:18025",
    ] {
        let mut cfg = (*test_config(&dir)).clone();
        cfg.auth.mode = AuthMode::None;
        cfg.http_bind = bind.to_string();
        assert!(cfg.validate().is_ok(), "loopback bind {bind} must pass");
    }

    for bind in ["0.0.0.0:18025", "[::]:18025", "192.168.1.10:18025"] {
        let mut cfg = (*test_config(&dir)).clone();
        cfg.auth.mode = AuthMode::None;
        cfg.http_bind = bind.to_string();
        let err = cfg
            .validate()
            .expect_err("non-loopback bind must be rejected");
        assert!(err.contains("AUTH_MODE=none"));
        assert!(err.contains("AUTH_NONE_ALLOW_NON_LOOPBACK"));

        cfg.auth.allow_non_loopback = true;
        assert!(
            cfg.validate().is_ok(),
            "non-loopback bind {bind} must pass with override"
        );
    }

    // MAX_PASSWORD_CONCURRENCY bounds check.
    let mut cfg = (*test_config(&dir)).clone();
    cfg.max_password_concurrency = 0;
    assert!(cfg.validate().is_err());
    cfg.max_password_concurrency = 17;
    assert!(cfg.validate().is_err());
    cfg.max_password_concurrency = 1;
    assert!(cfg.validate().is_ok());
    cfg.max_password_concurrency = 16;
    assert!(cfg.validate().is_ok());
}

fn extract_verify_token(raw_email: &str) -> String {
    let parsed = mail_parser::MessageParser::default()
        .parse(raw_email.as_bytes())
        .expect("verification email must parse as MIME");
    let text = parsed
        .body_text(0)
        .expect("verification email must have text body");
    let marker = "/forward/verify?token=";
    let start = text
        .find(marker)
        .expect("verification email must contain /forward/verify?token=")
        + marker.len();
    text[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect()
}

async fn wait_for_relay_count(received: &Arc<std::sync::Mutex<Vec<String>>>, expected: usize) {
    for _ in 0..60 {
        if received.lock().unwrap().len() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "timed out waiting for {expected} relay emails; got {}",
        received.lock().unwrap().len()
    );
}

#[tokio::test]
async fn email_forwarding_opt_in_confirmation_per_account_isolation_and_anti_enumeration() {
    let dir = TempDir::new().unwrap();
    let relay_accept = Arc::new(AtomicBool::new(true));
    let relay_received: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let relay_addr = spawn_mock_smtp_relay(relay_accept, relay_received.clone()).await;

    let mut cfg = (*test_config(&dir)).clone();
    cfg.smtp_relay = Some(SmtpRelayConfig {
        host: "127.0.0.1".to_string(),
        port: relay_addr.port(),
        username: String::new(),
        password: String::new(),
        from: "forward@fwd.example.org".to_string(),
        tls_mode: "none".to_string(),
    });
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);

    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        forwarder.clone(),
        events_tx.clone(),
        Arc::new(AtomicBool::new(true)),
    ));

    // 1. Account A saves bob@gmail.com -> unverified, automatically sends confirmation email.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/settings")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"default_forward_email":"bob@gmail.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let settings_a: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(settings_a["default_forward_email"], "bob@gmail.com");
    assert_eq!(settings_a["default_forward_email_verified"], false);

    wait_for_relay_count(&relay_received, 1).await;
    let token_a = {
        let mails = relay_received.lock().unwrap();
        assert!(mails[0].contains("Auto-Submitted: auto-generated"));
        let parsed = mail_parser::MessageParser::default()
            .parse(mails[0].as_bytes())
            .unwrap();
        let text = parsed.body_text(0).unwrap();
        let html = parsed.body_html(0).unwrap();
        assert!(text.contains("&action=refuse"));
        assert!(html.contains("&amp;action=refuse"));
        extract_verify_token(&mails[0])
    };
    assert_eq!(token_a.len(), crate::store::VERIFY_TOKEN_STR_LEN);

    // Saving an unrelated webhook with the unchanged email must NOT send another confirmation email.
    let wh = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    let resp_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/settings")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"default_forward_email":"bob@gmail.com","default_forward_webhook":"{wh}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_wh.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(relay_received.lock().unwrap().len(), 1);

    // 2. Before confirmation: cannot enable email forwarding, cannot send test email!
    store
        .create_permanent_address("user-a", "Alice", Some("perma"), "short", Store::now_secs())
        .unwrap();
    let enable_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/addresses/perma/forwarding")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"forward_email_enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_before.status(), StatusCode::BAD_REQUEST);

    let test_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/settings/test")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target":"email"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(test_before.status(), StatusCode::BAD_REQUEST);

    // 3. Public GET /forward/verify?token=... works unauthenticated and does NOT confirm on GET.
    let get_verify = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/forward/verify?token={token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_verify.status(), StatusCode::OK);
    assert_eq!(
        get_verify.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    let get_html = String::from_utf8(
        axum::body::to_bytes(get_verify.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(get_html.contains("bob@gmail.com"));
    assert!(get_html.contains("Permanently refuse"));
    assert!(
        !store
            .is_email_verified_for_user("user-a", "bob@gmail.com")
            .unwrap(),
        "GET must not mutate verification state"
    );

    // 4. Public POST /forward/verify with decision=confirm confirms for Account A only!
    let post_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token_a}&decision=confirm")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_confirm.status(), StatusCode::OK);
    assert!(
        store
            .is_email_verified_for_user("user-a", "bob@gmail.com")
            .unwrap()
    );

    // Reusing the token fails cleanly.
    let reuse = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token_a}&decision=confirm")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);

    // Account A can now enable email forwarding and send a test email.
    let enable_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/addresses/perma/forwarding")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"forward_email_enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_after.status(), StatusCode::OK);

    let test_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/settings/test")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target":"email"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(test_after.status(), StatusCode::OK);
    assert_eq!(relay_received.lock().unwrap().len(), 2);

    // 5. Account B configures the SAME bob@gmail.com:
    //    - Must see verified=false (no awareness of Account A's confirmation)
    //    - Must trigger a NEW confirmation email for Account B
    //    - Cannot enable forwarding until confirmed for Account B
    let resp_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/settings")
                .header("x-auth-user", "user-b")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"default_forward_email":"bob@gmail.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::OK);
    let settings_b: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_b.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(settings_b["default_forward_email_verified"], false);
    assert!(
        !store
            .is_email_verified_for_user("user-b", "bob@gmail.com")
            .unwrap()
    );

    wait_for_relay_count(&relay_received, 3).await;
    let token_b = extract_verify_token(&relay_received.lock().unwrap()[2]);
    assert_ne!(token_b, token_a);

    store
        .create_permanent_address("user-b", "Bob", Some("permb"), "short", Store::now_secs())
        .unwrap();
    let enable_b_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/addresses/permb/forwarding")
                .header("x-auth-user", "user-b")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"forward_email_enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_b_before.status(), StatusCode::BAD_REQUEST);

    // 6. Per-address override to an unverified email auto-pauses forwarding & sends confirmation!
    let ov_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/addresses/perma/forwarding")
                .header("x-auth-user", "user-a")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"forward_email_enabled":true,"forward_email_override":"carol@gmail.com"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ov_resp.status(), StatusCode::OK);
    let ov_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(ov_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ov_json["effective_forward_email"], "carol@gmail.com");
    assert_eq!(ov_json["effective_forward_email_verified"], false);
    assert_eq!(ov_json["forward_email_enabled"], false);
    wait_for_relay_count(&relay_received, 4).await;

    // Inbound mail to perma stores safely in inbox (does NOT forward or drop as no_store).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, cfg, store.clone(), tls, events_tx, forwarder).await;
    });
    let reply = send_smtp_message(
        smtp_addr,
        "sender@example.com",
        &["perma@example.org"],
        "From: S <sender@example.com>\r\nSubject: Stored safely\r\n\r\nHello",
    )
    .await;
    assert!(reply.starts_with("250 "));
    assert_eq!(relay_received.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn email_forwarding_permanent_refusal_revokes_existing_and_suppresses_silently() {
    let dir = TempDir::new().unwrap();
    let relay_accept = Arc::new(AtomicBool::new(true));
    let relay_received: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let relay_addr = spawn_mock_smtp_relay(relay_accept, relay_received.clone()).await;

    let mut cfg = (*test_config(&dir)).clone();
    cfg.smtp_relay = Some(SmtpRelayConfig {
        host: "127.0.0.1".to_string(),
        port: relay_addr.port(),
        username: String::new(),
        password: String::new(),
        from: "forward@fwd.example.org".to_string(),
        tls_mode: "none".to_string(),
    });
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);

    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    let now = Store::now_secs();
    // Account A confirms victim@gmail.com and enables forwarding on permA.
    store
        .update_user_settings(
            "user-a",
            Some("victim@gmail.com".to_string()),
            false,
            None,
            false,
            now,
        )
        .unwrap();
    verify_email_for_test(&store, "user-a", "victim@gmail.com", now);
    store
        .create_permanent_address("user-a", "Alice", Some("perma"), "short", now)
        .unwrap();
    store
        .update_address_forwarding(
            "user-a",
            "perma",
            ForwardingPatch {
                forward_email_enabled: Some(true),
                forward_webhook_enabled: Some(false),
                forward_keep_copy: Some(false),
                forward_email_override: None,
                clear_email_override: false,
                forward_webhook_override: None,
                clear_webhook_override: false,
            },
            None,
            now,
        )
        .unwrap();

    // Account B tries to add victim@gmail.com -> confirmation email sent.
    let resp_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/settings")
                .header("x-auth-user", "user-b")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"default_forward_email":"victim@gmail.com"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::OK);
    wait_for_relay_count(&relay_received, 1).await;
    let token_b = extract_verify_token(&relay_received.lock().unwrap()[0]);

    // Victim opens refuse link and submits decision=refuse!
    let get_refuse = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/forward/verify?token={token_b}&action=refuse"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_refuse.status(), StatusCode::OK);

    let post_refuse = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token_b}&decision=refuse")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_refuse.status(), StatusCode::OK);

    // Account A's confirmation is revoked and delivery plan immediately stops forwarding & no_store!
    assert!(
        !store
            .is_email_verified_for_user("user-a", "victim@gmail.com")
            .unwrap()
    );
    let (view_a, _) = store
        .get_inbox("user-a", "perma", Store::now_secs())
        .unwrap();
    assert!(!view_a.forward_email_enabled);
    assert!(!view_a.effective_forward_email_verified);
    match store
        .resolve_delivery_plan("perma", Store::now_secs())
        .unwrap()
    {
        DeliveryPlan::Deliver {
            forward_email_enabled,
            no_store,
            ..
        } => {
            assert!(!forward_email_enabled);
            assert!(!no_store, "revoked forwarding must never drop mail");
        }
        DeliveryPlan::Blackhole => panic!("unexpected blackhole"),
    }

    // Account C tries VICTIM@GMAIL.COM (case bypass attempt) -> identical pending response, ZERO emails sent!
    let resp_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/settings")
                .header("x-auth-user", "user-c")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"default_forward_email":"VICTIM@GMAIL.COM"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_c.status(), StatusCode::OK);
    let settings_c: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_c.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(settings_c["default_forward_email_verified"], false);
    assert_eq!(settings_c["daily_relay_used"], 0);

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        relay_received.lock().unwrap().len(),
        1,
        "permanently refused email must NEVER receive another email"
    );

    // Immediate resend by Account C hits the same 60s cooldown (429) as a non-refused email!
    let resend_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/settings/verify-email")
                .header("x-auth-user", "user-c")
                .header("origin", "https://inbox.example.org")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resend_c.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(relay_received.lock().unwrap().len(), 1);
}

#[test]
fn verify_token_expiry_sweep_daily_cap_and_clear_readd() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.verify_token_ttl_secs = 3600;
    cfg.max_verify_emails_per_user_per_day = 2;
    let store = Store::open(Arc::new(cfg)).unwrap();
    let t0 = 1_700_000_000;

    // Issue token -> valid before expiry, invalid after expiry.
    let token1 = match store
        .prepare_email_verification("user-1", "a@gmail.com", t0)
        .unwrap()
    {
        VerifyPrep::SendToken { token, .. } => token,
        other => panic!("expected SendToken, got {other:?}"),
    };
    assert!(
        store
            .lookup_verification_token(&token1, t0 + 3599)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .lookup_verification_token(&token1, t0 + 3600)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .confirm_verification_token(&token1, t0 + 3600)
            .unwrap(),
        VerifyDecisionOutcome::InvalidOrExpired
    );

    // Second email within same day succeeds; third hits daily verify cap!
    let token2 = match store
        .prepare_email_verification("user-1", "b@gmail.com", t0 + 10)
        .unwrap()
    {
        VerifyPrep::SendToken { token, .. } => token,
        other => panic!("expected SendToken, got {other:?}"),
    };
    assert!(matches!(
        store.prepare_email_verification("user-1", "c@gmail.com", t0 + 20),
        Err(StoreError::VerifyLimitReached)
    ));

    // Confirm b@gmail.com, then sweep past token1's expiry -> b@gmail.com stays verified!
    assert!(matches!(
        store.confirm_verification_token(&token2, t0 + 30).unwrap(),
        VerifyDecisionOutcome::Confirmed { .. }
    ));
    store.sweep(t0 + 4000, 0, false).unwrap();
    assert!(
        store
            .is_email_verified_for_user("user-1", "b@gmail.com")
            .unwrap()
    );

    // Clearing default email and re-adding b@gmail.com keeps it verified for user-1.
    store
        .update_user_settings(
            "user-1",
            Some("b@gmail.com".to_string()),
            false,
            None,
            false,
            t0 + 4001,
        )
        .unwrap();
    let cleared = store
        .update_user_settings("user-1", None, true, None, false, t0 + 4002)
        .unwrap();
    assert!(cleared.default_forward_email.is_none());
    let (readded, need_verify) = store
        .update_user_settings_tracking(
            "user-1",
            Some("b@gmail.com".to_string()),
            false,
            None,
            false,
            t0 + 4003,
        )
        .unwrap();
    assert!(readded.default_forward_email_verified);
    assert!(need_verify.is_none());
}

#[tokio::test]
async fn forwarding_feature_toggles_hide_api_and_disable_delivery() {
    let wh = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    let now = Store::now_secs();

    // --- Case 1: Both email & Discord forwarding disabled ---
    {
        let dir = TempDir::new().unwrap();
        // Pre-populate DB with enabled forwarding while features were on, then reopen with both disabled!
        {
            let store_on = Store::open(test_config(&dir)).unwrap();
            store_on
                .update_user_settings(
                    "u1",
                    Some("a@gmail.com".to_string()),
                    false,
                    Some(wh.to_string()),
                    false,
                    now,
                )
                .unwrap();
            verify_email_for_test(&store_on, "u1", "a@gmail.com", now);
            store_on
                .create_permanent_address("u1", "Alice", Some("box1"), "short", now)
                .unwrap();
            store_on
                .update_address_forwarding(
                    "u1",
                    "box1",
                    ForwardingPatch {
                        forward_email_enabled: Some(true),
                        forward_webhook_enabled: Some(true),
                        forward_keep_copy: Some(false),
                        forward_email_override: None,
                        clear_email_override: false,
                        forward_webhook_override: None,
                        clear_webhook_override: false,
                    },
                    None,
                    now,
                )
                .unwrap();
        }

        let mut cfg = (*test_config(&dir)).clone();
        cfg.enable_email_forwarding = false;
        cfg.enable_discord_forwarding = false;
        cfg.validate().unwrap();
        let cfg = Arc::new(cfg);
        let store = Store::open(cfg.clone()).unwrap();
        let forwarder = Forwarder::new(cfg.clone());
        let (events_tx, _) = broadcast::channel::<MailEvent>(16);
        let app = http::router(AppState::new(
            cfg,
            store.clone(),
            forwarder,
            events_tx,
            Arc::new(AtomicBool::new(true)),
        ));

        // /api/me reports both disabled
        let me_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me")
                    .header("x-auth-user", "u1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(me_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(me_json["email_forwarding_enabled"], false);
        assert_eq!(me_json["discord_forwarding_enabled"], false);
        assert_eq!(me_json["smtp_relay_configured"], false);

        // All forwarding endpoints return 404
        for (method, uri, body) in [
            ("GET", "/api/settings", ""),
            (
                "PUT",
                "/api/settings",
                r#"{"default_forward_email":"a@gmail.com"}"#,
            ),
            ("POST", "/api/settings/test", r#"{"target":"email"}"#),
            ("POST", "/api/settings/verify-email", "{}"),
            (
                "PUT",
                "/api/addresses/box1/forwarding",
                r#"{"forward_email_enabled":true}"#,
            ),
            ("GET", "/forward/verify?token=abc", ""),
            ("POST", "/forward/verify", "token=abc&decision=confirm"),
        ] {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-auth-user", "u1")
                .header("origin", "https://inbox.example.org");
            if !body.is_empty() {
                req = req.header("content-type", "application/json");
            }
            let r = app
                .clone()
                .oneshot(req.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{method} {uri} must 404");
        }

        // Inbox still works, with all forwarding fields masked off
        let inbox_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/addresses/box1")
                    .header("x-auth-user", "u1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inbox_resp.status(), StatusCode::OK);
        let inbox_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(inbox_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(inbox_json["address"]["forward_email_enabled"], false);
        assert_eq!(inbox_json["address"]["forward_webhook_enabled"], false);
        assert!(inbox_json["address"]["effective_forward_email"].is_null());

        // Delivery plan must NOT forward and must NOT drop mail (no_store = false)
        match store.resolve_delivery_plan("box1", now + 1).unwrap() {
            DeliveryPlan::Deliver {
                no_store,
                forward_email_enabled,
                forward_webhook_enabled,
                ..
            } => {
                assert!(!no_store);
                assert!(!forward_email_enabled);
                assert!(!forward_webhook_enabled);
            }
            DeliveryPlan::Blackhole => panic!("unexpected blackhole"),
        }
    }

    // --- Case 2: Only Discord enabled (email disabled) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = (*test_config(&dir)).clone();
        cfg.enable_email_forwarding = false;
        cfg.enable_discord_forwarding = true;
        let cfg = Arc::new(cfg);
        let store = Store::open(cfg.clone()).unwrap();
        store
            .create_permanent_address("u1", "Alice", Some("boxd"), "short", now)
            .unwrap();
        let app = http::router(AppState::new(
            cfg.clone(),
            store,
            Forwarder::new(cfg),
            broadcast::channel::<MailEvent>(16).0,
            Arc::new(AtomicBool::new(true)),
        ));

        // Discord settings & toggle work with zero email confirmation
        let put_wh = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/settings")
                    .header("x-auth-user", "u1")
                    .header("origin", "https://inbox.example.org")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"default_forward_webhook":"{wh}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_wh.status(), StatusCode::OK);

        let en_wh = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/addresses/boxd/forwarding")
                    .header("x-auth-user", "u1")
                    .header("origin", "https://inbox.example.org")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"forward_webhook_enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(en_wh.status(), StatusCode::OK);

        // Email operations return 404
        for (method, uri, body) in [
            (
                "PUT",
                "/api/settings",
                r#"{"default_forward_email":"a@gmail.com"}"#,
            ),
            ("POST", "/api/settings/test", r#"{"target":"email"}"#),
            ("POST", "/api/settings/verify-email", "{}"),
            (
                "PUT",
                "/api/addresses/boxd/forwarding",
                r#"{"forward_email_enabled":false}"#,
            ),
            ("GET", "/forward/verify?token=abc", ""),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("x-auth-user", "u1")
                        .header("origin", "https://inbox.example.org")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{method} {uri} must 404");
        }
    }

    // --- Case 3: Only Email enabled (Discord disabled) ---
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = (*test_config(&dir)).clone();
        cfg.enable_email_forwarding = true;
        cfg.enable_discord_forwarding = false;
        let cfg = Arc::new(cfg);
        let store = Store::open(cfg.clone()).unwrap();
        store
            .create_permanent_address("u1", "Alice", Some("boxe"), "short", now)
            .unwrap();
        let app = http::router(AppState::new(
            cfg.clone(),
            store,
            Forwarder::new(cfg),
            broadcast::channel::<MailEvent>(16).0,
            Arc::new(AtomicBool::new(true)),
        ));

        // Discord operations return 404
        for (method, uri, body) in [
            (
                "PUT",
                "/api/settings",
                format!(r#"{{"default_forward_webhook":"{wh}"}}"#),
            ),
            (
                "POST",
                "/api/settings/test",
                r#"{"target":"webhook"}"#.to_string(),
            ),
            (
                "PUT",
                "/api/addresses/boxe/forwarding",
                r#"{"forward_webhook_enabled":false}"#.to_string(),
            ),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("x-auth-user", "u1")
                        .header("origin", "https://inbox.example.org")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{method} {uri} must 404");
        }

        // Email settings still respond 200
        let get_s = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/settings")
                    .header("x-auth-user", "u1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_s.status(), StatusCode::OK);
    }
}

// ---------------------------------------------------------------------------
// Configuration file loading
// ---------------------------------------------------------------------------

type ConfigCheck = fn(&Config) -> bool;

/// Name, value, companion variables, and the assertion that proves the value
/// reached the right field.
type EnvCase = (
    &'static str,
    String,
    &'static [(&'static str, &'static str)],
    ConfigCheck,
);

fn load_with(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
    let map: std::collections::HashMap<&str, String> = pairs
        .iter()
        .map(|(key, value)| (*key, value.to_string()))
        .collect();
    Config::load_from(|key| map.get(key).cloned())
}

fn write_config(dir: &TempDir, body: &str) -> String {
    let path = dir.path().join("config.toml");
    std::fs::write(&path, body).expect("write config file");
    path.to_string_lossy().into_owned()
}

/// Load one config file body, isolated from the host's default paths.
fn load_body(body: &str) -> Result<Config, ConfigError> {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(&dir, body);
    load_with(&[("CONFIG_FILE", path.as_str())])
}

/// One environment variable and the config field it must reach.
///
/// `extra` carries companion variables a value only makes sense with (a relay
/// port needs a relay host).
fn env_cases(config_path: &str) -> Vec<EnvCase> {
    vec![
        ("MAIL_DOMAIN", "mail.test".to_string(), &[], |c| {
            c.mail_domain == "mail.test"
        }),
        ("SMTP_HOSTNAME", "smtp.test".to_string(), &[], |c| {
            c.smtp_hostname == "smtp.test"
        }),
        ("SMTP_BIND", "0.0.0.0:2525".to_string(), &[], |c| {
            c.smtp_bind == "0.0.0.0:2525"
        }),
        ("HTTP_BIND", "127.0.0.1:19025".to_string(), &[], |c| {
            c.http_bind == "127.0.0.1:19025"
        }),
        ("DATA_DIR", "/tmp/email-proxy-data".to_string(), &[], |c| {
            c.data_dir == std::path::Path::new("/tmp/email-proxy-data")
        }),
        ("PUBLIC_ORIGIN", "https://mail.test".to_string(), &[], |c| {
            c.public_origin == "https://mail.test"
        }),
        (
            "ALLOWED_HOSTS",
            "tailnet.example.ts.net, alt.test".to_string(),
            &[],
            |c| c.allowed_hosts == vec!["tailnet.example.ts.net", "alt.test"],
        ),
        ("RUST_LOG", "debug".to_string(), &[], |c| {
            c.log_level == "debug"
        }),
        ("TLS_CERT_PATH", "/tmp/cert.pem".to_string(), &[], |c| {
            c.tls_cert_path.as_deref() == Some(std::path::Path::new("/tmp/cert.pem"))
        }),
        ("TLS_KEY_PATH", "/tmp/key.pem".to_string(), &[], |c| {
            c.tls_key_path.as_deref() == Some(std::path::Path::new("/tmp/key.pem"))
        }),
        ("AUTH_MODE", "none".to_string(), &[], |c| {
            c.auth.mode == AuthMode::None
        }),
        ("AUTH_USER_HEADER", "X-User-Id".to_string(), &[], |c| {
            c.auth.user_header == "X-User-Id"
        }),
        ("AUTH_NAME_HEADER", "X-User-Name".to_string(), &[], |c| {
            c.auth.name_header == "X-User-Name"
        }),
        (
            "INTERNAL_AUTH_HEADER",
            "X-Gateway-Secret".to_string(),
            &[],
            |c| c.auth.internal_header == "X-Gateway-Secret",
        ),
        ("AUTH_ANONYMOUS_USER_ID", "anon-1".to_string(), &[], |c| {
            c.auth.anonymous_user_id == "anon-1"
        }),
        (
            "AUTH_ANONYMOUS_USER_NAME",
            "Anon One".to_string(),
            &[],
            |c| c.auth.anonymous_user_name == "Anon One",
        ),
        ("AUTH_NONE_ALLOW_NON_LOOPBACK", "1".to_string(), &[], |c| {
            c.auth.allow_non_loopback
        }),
        (
            "AUTH_HEADER_ALLOW_NO_INTERNAL_TOKEN",
            "1".to_string(),
            &[],
            |c| c.auth.allow_header_without_internal_token,
        ),
        (
            "INTERNAL_AUTH_TOKEN",
            "shared-secret".to_string(),
            &[],
            |c| c.internal_auth_token.as_deref() == Some("shared-secret"),
        ),
        ("UNREAD_TTL_SECS", "100000".to_string(), &[], |c| {
            c.unread_ttl_secs == 100_000
        }),
        ("READ_TTL_SECS", "7200".to_string(), &[], |c| {
            c.read_ttl_secs == 7200
        }),
        (
            "PERMANENT_UNREAD_TTL_SECS",
            "691200".to_string(),
            &[],
            |c| c.permanent_unread_ttl_secs == 691_200,
        ),
        ("PERMANENT_READ_TTL_SECS", "7200".to_string(), &[], |c| {
            c.permanent_read_ttl_secs == 7200
        }),
        ("LOCK_DURATION_SECS", "3600".to_string(), &[], |c| {
            c.lock_duration_secs == 3600
        }),
        ("MAX_LOCK_HORIZON_SECS", "1209600".to_string(), &[], |c| {
            c.max_lock_horizon_secs == 1_209_600
        }),
        ("IDLE_UNLOCKED_TTL_SECS", "7200".to_string(), &[], |c| {
            c.idle_unlocked_ttl_secs == 7200
        }),
        ("TOMBSTONE_TTL_SECS", "3600".to_string(), &[], |c| {
            c.tombstone_ttl_secs == 3600
        }),
        ("MAX_MESSAGE_BYTES", "2097152".to_string(), &[], |c| {
            c.max_message_bytes == 2 * 1024 * 1024
        }),
        ("MAX_RECIPIENTS", "5".to_string(), &[], |c| {
            c.max_recipients == 5
        }),
        ("MAX_TOTAL_BYTES", "524288000".to_string(), &[], |c| {
            c.max_total_bytes == 524_288_000
        }),
        ("MAX_UNCLAIMED_BYTES", "104857600".to_string(), &[], |c| {
            c.max_unclaimed_bytes == 104_857_600
        }),
        ("MAX_UNCLAIMED_MESSAGES", "250".to_string(), &[], |c| {
            c.max_unclaimed_messages == 250
        }),
        ("MAX_MESSAGES_PER_ADDRESS", "50".to_string(), &[], |c| {
            c.max_messages_per_address == 50
        }),
        ("MAX_BYTES_PER_ADDRESS", "33554432".to_string(), &[], |c| {
            c.max_bytes_per_address == 33_554_432
        }),
        ("MAX_LOCKS_PER_USER", "25".to_string(), &[], |c| {
            c.max_locks_per_user == 25
        }),
        ("MAX_PERMANENT_PER_USER", "3".to_string(), &[], |c| {
            c.max_permanent_per_user == 3
        }),
        ("MAX_CONNS_PER_IP", "7".to_string(), &[], |c| {
            c.max_conns_per_ip == 7
        }),
        ("MAX_SMTP_CONNS_GLOBAL", "33".to_string(), &[], |c| {
            c.max_smtp_conns_global == 33
        }),
        (
            "MAX_SMTP_INFLIGHT_BYTES",
            "33554432".to_string(),
            &[],
            |c| c.max_smtp_inflight_bytes == 33_554_432,
        ),
        ("MAX_MSGS_PER_IP_PER_MIN", "44".to_string(), &[], |c| {
            c.max_msgs_per_ip_per_min == 44
        }),
        ("MAX_MSGS_PER_IP_PER_DAY", "555".to_string(), &[], |c| {
            c.max_msgs_per_ip_per_day == 555
        }),
        (
            "MAX_BYTES_PER_IP_PER_DAY",
            "67108864".to_string(),
            &[],
            |c| c.max_bytes_per_ip_per_day == 67_108_864,
        ),
        (
            "MAX_HTTP_RENDER_INFLIGHT_BYTES",
            "33554432".to_string(),
            &[],
            |c| c.max_http_render_inflight_bytes == 33_554_432,
        ),
        ("MAX_SSE_PER_USER", "6".to_string(), &[], |c| {
            c.max_sse_per_user == 6
        }),
        ("MAX_PASSWORD_CONCURRENCY", "2".to_string(), &[], |c| {
            c.max_password_concurrency == 2
        }),
        ("ENABLE_EMAIL_FORWARDING", "0".to_string(), &[], |c| {
            !c.enable_email_forwarding
        }),
        ("ENABLE_DISCORD_FORWARDING", "0".to_string(), &[], |c| {
            !c.enable_discord_forwarding
        }),
        ("VERIFY_TOKEN_TTL_SECS", "7200".to_string(), &[], |c| {
            c.verify_token_ttl_secs == 7200
        }),
        ("MAX_VERIFY_EMAILS_PER_DAY", "7".to_string(), &[], |c| {
            c.max_verify_emails_per_user_per_day == 7
        }),
        ("MAX_FORWARD_BYTES", "1048576".to_string(), &[], |c| {
            c.max_forward_bytes == 1024 * 1024
        }),
        (
            "MAX_FORWARD_INFLIGHT_BYTES",
            "8388608".to_string(),
            &[],
            |c| c.max_forward_inflight_bytes == 8 * 1024 * 1024,
        ),
        ("MAX_RELAY_EMAILS_PER_DAY", "42".to_string(), &[], |c| {
            c.max_relay_emails_per_user_per_day == 42
        }),
        ("SMTP_RELAY_HOST", "relay.test".to_string(), &[], |c| {
            c.smtp_relay
                .as_ref()
                .is_some_and(|relay| relay.host == "relay.test")
        }),
        (
            "SMTP_RELAY_PORT",
            "2525".to_string(),
            &[("SMTP_RELAY_HOST", "relay.test")],
            |c| {
                c.smtp_relay
                    .as_ref()
                    .is_some_and(|relay| relay.port == 2525)
            },
        ),
        (
            "SMTP_RELAY_TLS",
            "smtps".to_string(),
            &[("SMTP_RELAY_HOST", "relay.test")],
            |c| {
                c.smtp_relay
                    .as_ref()
                    .is_some_and(|relay| relay.tls_mode == "smtps")
            },
        ),
        (
            "SMTP_RELAY_USER",
            "relay-user".to_string(),
            &[("SMTP_RELAY_HOST", "relay.test")],
            |c| {
                c.smtp_relay
                    .as_ref()
                    .is_some_and(|relay| relay.username == "relay-user")
            },
        ),
        (
            "SMTP_RELAY_PASS",
            "relay-pass".to_string(),
            &[("SMTP_RELAY_HOST", "relay.test")],
            |c| {
                c.smtp_relay
                    .as_ref()
                    .is_some_and(|relay| relay.password == "relay-pass")
            },
        ),
        (
            "SMTP_RELAY_FROM",
            "fwd@mail.test".to_string(),
            &[("SMTP_RELAY_HOST", "relay.test")],
            |c| {
                c.smtp_relay
                    .as_ref()
                    .is_some_and(|relay| relay.from == "fwd@mail.test")
            },
        ),
        ("CONFIG_FILE", config_path.to_string(), &[], |c| {
            c.config_file.is_some()
        }),
    ]
}

/// Every environment variable documented in the README must still be read, and
/// must still land on the field it used to fill.
#[test]
fn every_env_var_reaches_the_config() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(&dir, "");
    let cases = env_cases(&path);

    for (key, value, extra, check) in &cases {
        let mut pairs: Vec<(&str, &str)> = vec![("CONFIG_FILE", path.as_str())];
        pairs.push((key, value.as_str()));
        for (extra_key, extra_value) in *extra {
            pairs.push((extra_key, extra_value));
        }
        let config = load_with(&pairs).unwrap_or_else(|error| panic!("{key}: {error}"));
        assert!(
            check(&config),
            "{key}={value} did not reach the configuration struct"
        );
    }

    let mut covered: Vec<&str> = cases.iter().map(|(key, ..)| *key).collect();
    covered.sort_unstable();
    let mut expected: Vec<&str> = ENV_KEYS.to_vec();
    expected.sort_unstable();
    assert_eq!(
        covered, expected,
        "the env-var matrix and ENV_KEYS disagree: a variable was added or dropped"
    );
}

/// Guards the matrix against vacuous rows: every assertion must fail on a
/// config built without its variable, otherwise a dropped variable would still
/// look covered.
#[test]
fn env_case_matrix_has_no_vacuous_rows() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(&dir, "");
    let base = load_with(&[("CONFIG_FILE", path.as_str())]).expect("defaults load");

    for (key, value, _extra, check) in env_cases(&path) {
        // CONFIG_FILE is the file path being exercised, not a value on top of
        // the defaults.
        if key == config_file::CONFIG_FILE_ENV {
            continue;
        }
        assert!(
            !check(&base),
            "the assertion for {key}={value} also passes on defaults, so it cannot detect a dropped variable"
        );
    }
}

/// The loader must consult every key exactly once, whether or not a file
/// supplies the value.
#[test]
fn loader_consults_every_env_key_once() {
    let read: std::cell::RefCell<std::collections::BTreeMap<String, usize>> =
        std::cell::RefCell::new(std::collections::BTreeMap::new());
    let _result = Config::load_from(|key| {
        *read.borrow_mut().entry(key.to_string()).or_default() += 1;
        None
    });
    let read = read.into_inner();

    let mut seen: Vec<&str> = read.keys().map(String::as_str).collect();
    seen.sort_unstable();
    let mut expected: Vec<&str> = ENV_KEYS.to_vec();
    expected.sort_unstable();
    assert_eq!(seen, expected, "loader and ENV_KEYS disagree");
    assert!(
        read.values().all(|count| *count == 1),
        "a key was consulted more than once: {read:?}"
    );
}

#[test]
fn bundled_example_config_is_valid() {
    let body = include_str!("../deploy/email-proxy.toml.example");
    let config = load_body(body).expect("the shipped example must load");
    assert_eq!(config.mail_domain, "example.org");
    assert_eq!(config.smtp_hostname, "mx.example.org");
    // The shipped template must keep the safe default: a copy that goes to
    // production with a reverse proxy must not silently disable auth.
    assert_eq!(config.auth.mode, AuthMode::Header);
    assert!(!config.auth.allow_non_loopback);
    assert_eq!(config.unread_ttl_secs, 24 * 3600);
    assert_eq!(config.tombstone_ttl_secs, 90 * 24 * 3600);
    assert_eq!(config.max_message_bytes, 15 * 1024 * 1024);
    assert_eq!(config.max_password_concurrency, 4);
    // The example must not ship a usable secret or start forwarding to a
    // placeholder relay when copied.
    assert!(config.internal_auth_token.is_none());
    assert!(config.smtp_relay.is_none());
}

#[test]
fn empty_config_file_matches_defaults() {
    let from_file = load_body("").expect("empty file loads");
    let defaults = load_body("").expect("empty file loads");
    assert_eq!(from_file.mail_domain, "example.org");
    assert_eq!(from_file.smtp_bind, "0.0.0.0:25");
    assert_eq!(from_file.http_bind, "127.0.0.1:18025");
    assert_eq!(from_file.data_dir, std::path::Path::new("./data"));
    assert_eq!(from_file.public_origin, "https://inbox.example.org");
    assert_eq!(from_file.log_level, "info");
    assert_eq!(from_file.auth.mode, AuthMode::Header);
    assert_eq!(from_file.max_recipients, 20);
    assert!(from_file.smtp_relay.is_none());
    assert_eq!(from_file.max_total_bytes, defaults.max_total_bytes);
}

#[test]
fn config_file_durations_and_sizes() {
    let config = load_body(
        r#"
[retention]
unread = "36h"
read = "2h"
tombstone = 3600

[limits]
max_message_bytes = "2MiB"
max_total_bytes = 1024
max_recipients = 7
"#,
    )
    .expect("loads");

    assert_eq!(config.unread_ttl_secs, 36 * 3600);
    assert_eq!(config.read_ttl_secs, 2 * 3600);
    assert_eq!(config.tombstone_ttl_secs, 3600);
    assert_eq!(config.max_message_bytes, 2 * 1024 * 1024);
    assert_eq!(config.max_total_bytes, 1024);
    assert_eq!(config.max_recipients, 7);
}

#[test]
fn env_overrides_config_file() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(&dir, "[limits]\nmax_recipients = 10\n");

    let file_only = load_with(&[("CONFIG_FILE", path.as_str())]).expect("loads");
    assert_eq!(file_only.max_recipients, 10);

    let overridden =
        load_with(&[("CONFIG_FILE", path.as_str()), ("MAX_RECIPIENTS", "20")]).expect("loads");
    assert_eq!(overridden.max_recipients, 20);
}

#[test]
fn unknown_config_key_is_rejected() {
    let error = load_body("[limits]\nmax_connections = 5\n").expect_err("must be rejected");
    let message = error.to_string();
    assert!(
        message.contains("max_connections"),
        "error should name the key: {message}"
    );
}

#[test]
fn invalid_duration_is_rejected() {
    let error = load_body("[retention]\nunread = \"24x\"\n").expect_err("must be rejected");
    let message = error.to_string();
    assert!(
        message.contains("invalid duration") && message.contains("retention.unread"),
        "error should name the field: {message}"
    );
}

#[test]
fn missing_explicit_config_file_is_rejected() {
    let error = load_with(&[("CONFIG_FILE", "/nonexistent/email-proxy.toml")])
        .expect_err("must be rejected");
    assert!(matches!(error, ConfigError::MissingFile { .. }));
    assert!(error.to_string().contains("does not exist"));
}

#[test]
fn config_file_values_still_validate() {
    let error =
        load_body("[retention]\nunread = \"24h\"\nread = \"48h\"\n").expect_err("must be rejected");
    assert!(
        error
            .to_string()
            .contains("READ_TTL_SECS cannot exceed UNREAD_TTL_SECS"),
        "unexpected error: {error}"
    );
}

#[test]
fn relay_section_derives_tls_and_sender() {
    let config = load_body("[relay]\nhost = \"smtp.example.org\"\nport = 465\n").expect("loads");
    let relay = config.smtp_relay.expect("relay enabled by host");
    assert_eq!(relay.tls_mode, "smtps");
    assert_eq!(relay.from, "forward@example.org");
    assert_eq!(relay.username, "");
}

#[test]
fn relay_block_without_host_disables_forwarding() {
    let config = load_body("[relay]\nusername = \"someone@example.org\"\n").expect("loads");
    assert!(config.smtp_relay.is_none());
}

#[test]
fn blank_config_path_disables_discovery() {
    // Blank means "no file", so this is deterministic even on a host that has
    // /etc/email-proxy/config.toml.
    let config = load_with(&[("CONFIG_FILE", "")]).expect("blank path is ignored");
    assert_eq!(config.mail_domain, "example.org");
    assert!(config.config_file.is_none());
}

#[cfg(unix)]
#[test]
fn secret_config_file_permissions_warn() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "").expect("write");

    let mut with_secret = config_file::FileConfig::default();
    with_secret.security.internal_auth_token = Some("secret".to_string());
    let without_secret = config_file::FileConfig::default();

    let set_mode = |mode: u32| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };

    set_mode(0o600);
    assert!(config_file::secret_permissions_warning(&path, &with_secret).is_none());
    // Group read is the documented systemd setup and must stay quiet.
    set_mode(0o640);
    assert!(config_file::secret_permissions_warning(&path, &with_secret).is_none());
    // Group write and any world bit are reported.
    set_mode(0o660);
    assert!(config_file::secret_permissions_warning(&path, &with_secret).is_some());
    set_mode(0o644);
    assert!(config_file::secret_permissions_warning(&path, &with_secret).is_some());
    // A file without a secret is never nagged about, whatever its mode.
    assert!(config_file::secret_permissions_warning(&path, &without_secret).is_none());
}

/// Every key in the schema, so a renamed or mistyped serde field is caught.
#[test]
fn full_config_file_covers_every_key() {
    let config = load_body(
        r#"
[server]
mail_domain = "full.test"
smtp_hostname = "smtp.full.test"
smtp_bind = "0.0.0.0:2526"
http_bind = "127.0.0.1:18027"
data_dir = "/tmp/full-data"
public_origin = "https://full.test"
log = "warn"

[tls]
cert_path = "/tmp/full-cert.pem"
key_path = "/tmp/full-key.pem"

[auth]
mode = "header"
user_header = "X-Full-User"
name_header = "X-Full-Name"
internal_header = "X-Full-Auth"
anonymous_user_id = "full-anon"
anonymous_user_name = "Full Anon"
allow_none_non_loopback = true

[security]
internal_auth_token = "full-secret"

[retention]
unread = "36h"
read = "2h"
permanent_unread = "10d"
permanent_read = "2d"
lock_duration = "3d"
max_lock_horizon = "5d"
idle_unlocked = "12h"
tombstone = "30d"

[limits]
max_message_bytes = "10MiB"
max_recipients = 33
max_total_bytes = "2GiB"
max_unclaimed_bytes = "128MiB"
max_unclaimed_messages = 400
max_messages_per_address = 80
max_bytes_per_address = "32MiB"
max_locks_per_user = 40
max_permanent_per_user = 4
max_conns_per_ip = 9
max_smtp_conns_global = 55
max_smtp_inflight_bytes = "128MiB"
max_msgs_per_ip_per_min = 25
max_sse_per_user = 7
max_password_concurrency = 3

[forwarding]
email_enabled = true
discord_enabled = false
verify_token_ttl = "6h"
max_verify_emails_per_day = 6
max_forward_bytes = "4MiB"
max_forward_inflight_bytes = "32MiB"
max_relay_emails_per_day = 90

[relay]
host = "relay.full.test"
port = 465
tls = "smtps"
username = "relay-user"
password = "relay-pass"
from = "fwd@full.test"
"#,
    )
    .expect("every key must load");

    assert_eq!(config.mail_domain, "full.test");
    assert_eq!(config.smtp_hostname, "smtp.full.test");
    assert_eq!(config.smtp_bind, "0.0.0.0:2526");
    assert_eq!(config.http_bind, "127.0.0.1:18027");
    assert_eq!(config.public_origin, "https://full.test");
    assert_eq!(config.data_dir, std::path::Path::new("/tmp/full-data"));
    assert_eq!(config.log_level, "warn");
    assert_eq!(
        config.tls_cert_path.as_deref(),
        Some(std::path::Path::new("/tmp/full-cert.pem"))
    );
    assert_eq!(
        config.tls_key_path.as_deref(),
        Some(std::path::Path::new("/tmp/full-key.pem"))
    );
    assert_eq!(config.auth.mode, AuthMode::Header);
    assert_eq!(config.auth.user_header, "X-Full-User");
    assert_eq!(config.auth.name_header, "X-Full-Name");
    assert_eq!(config.auth.internal_header, "X-Full-Auth");
    assert_eq!(config.auth.anonymous_user_name, "Full Anon");
    assert_eq!(config.auth.anonymous_user_id, "full-anon");
    assert!(config.auth.allow_non_loopback);
    assert_eq!(config.internal_auth_token.as_deref(), Some("full-secret"));
    assert_eq!(config.unread_ttl_secs, 36 * 3600);
    assert_eq!(config.read_ttl_secs, 2 * 3600);
    assert_eq!(config.permanent_unread_ttl_secs, 10 * 24 * 3600);
    assert_eq!(config.permanent_read_ttl_secs, 2 * 24 * 3600);
    assert_eq!(config.lock_duration_secs, 3 * 24 * 3600);
    assert_eq!(config.max_lock_horizon_secs, 5 * 24 * 3600);
    assert_eq!(config.idle_unlocked_ttl_secs, 12 * 3600);
    assert_eq!(config.tombstone_ttl_secs, 30 * 24 * 3600);
    assert_eq!(config.max_message_bytes, 10 * 1024 * 1024);
    assert_eq!(config.max_recipients, 33);
    assert_eq!(config.max_total_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(config.max_unclaimed_bytes, 128 * 1024 * 1024);
    assert_eq!(config.max_unclaimed_messages, 400);
    assert_eq!(config.max_messages_per_address, 80);
    assert_eq!(config.max_bytes_per_address, 32 * 1024 * 1024);
    assert_eq!(config.max_locks_per_user, 40);
    assert_eq!(config.max_permanent_per_user, 4);
    assert_eq!(config.max_conns_per_ip, 9);
    assert_eq!(config.max_smtp_conns_global, 55);
    assert_eq!(config.max_smtp_inflight_bytes, 128 * 1024 * 1024);
    assert_eq!(config.max_msgs_per_ip_per_min, 25);
    assert_eq!(config.max_sse_per_user, 7);
    assert_eq!(config.max_password_concurrency, 3);
    assert!(config.enable_email_forwarding);
    assert!(!config.enable_discord_forwarding);
    assert_eq!(config.verify_token_ttl_secs, 6 * 3600);
    assert_eq!(config.max_verify_emails_per_user_per_day, 6);
    assert_eq!(config.max_forward_bytes, 4 * 1024 * 1024);
    assert_eq!(config.max_forward_inflight_bytes, 32 * 1024 * 1024);
    assert_eq!(config.max_relay_emails_per_user_per_day, 90);
    let relay = config.smtp_relay.expect("relay configured");
    assert_eq!(relay.host, "relay.full.test");
    assert_eq!(relay.port, 465);
    assert_eq!(relay.tls_mode, "smtps");
    assert_eq!(relay.username, "relay-user");
    assert_eq!(relay.password, "relay-pass");
    assert_eq!(relay.from, "fwd@full.test");
}

#[test]
fn blank_env_var_clears_file_value() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(
        &dir,
        r#"
[tls]
cert_path = "/tmp/cert.pem"
key_path = "/tmp/key.pem"

[security]
internal_auth_token = "file-secret"

[relay]
host = "relay.test"
"#,
    );

    let from_file = load_with(&[("CONFIG_FILE", path.as_str())]).expect("loads");
    assert!(from_file.tls_cert_path.is_some());
    assert!(from_file.internal_auth_token.is_some());
    assert!(from_file.smtp_relay.is_some());

    let cleared = load_with(&[
        ("CONFIG_FILE", path.as_str()),
        ("TLS_CERT_PATH", ""),
        ("TLS_KEY_PATH", ""),
        ("INTERNAL_AUTH_TOKEN", ""),
        ("SMTP_RELAY_HOST", ""),
    ])
    .expect("loads");
    assert!(cleared.tls_cert_path.is_none());
    assert!(cleared.tls_key_path.is_none());
    assert!(cleared.internal_auth_token.is_none());
    assert!(cleared.smtp_relay.is_none());
}

#[test]
fn file_bool_survives_absent_env_var_and_yields_to_present_one() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(
        &dir,
        "[auth]
allow_none_non_loopback = true
",
    );

    let file_only = load_with(&[("CONFIG_FILE", path.as_str())]).expect("loads");
    assert!(file_only.auth.allow_non_loopback);

    let disabled = load_with(&[
        ("CONFIG_FILE", path.as_str()),
        ("AUTH_NONE_ALLOW_NON_LOOPBACK", "0"),
    ])
    .expect("loads");
    assert!(!disabled.auth.allow_non_loopback);
}

#[test]
fn env_override_is_validated_against_file_values() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(
        &dir,
        r#"
[retention]
unread = "24h"
read = "4h"
"#,
    );

    // Dropping UNREAD_TTL_SECS below the file's read TTL must fail validation
    // of the merged result, not of either source alone.
    let error = load_with(&[("CONFIG_FILE", path.as_str()), ("UNREAD_TTL_SECS", "3600")])
        .expect_err("merged config is invalid");
    assert!(
        error
            .to_string()
            .contains("READ_TTL_SECS cannot exceed UNREAD_TTL_SECS"),
        "unexpected error: {error}"
    );
}

#[test]
fn config_file_pointing_at_a_directory_is_rejected() {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().to_string_lossy().into_owned();
    let error = load_with(&[("CONFIG_FILE", path.as_str())]).expect_err("must be rejected");
    assert!(matches!(error, ConfigError::NotAFile { .. }));
    assert!(error.to_string().contains("not a regular file"));
}

#[test]
fn disabling_email_forwarding_drops_the_relay() {
    let config =
        load_body("[relay]\nhost = \"relay.test\"\n\n[forwarding]\nemail_enabled = false\n")
            .expect("loads");
    assert!(!config.enable_email_forwarding);
    assert!(
        config.smtp_relay.is_none(),
        "a relay block must not survive the toggle"
    );
    assert!(!config.is_relay_active());
    assert!(
        config.any_forwarding_enabled(),
        "discord forwarding stays on"
    );
}

#[test]
fn invalid_forwarding_flag_is_rejected() {
    let dir = TempDir::new().expect("temp dir");
    let path = write_config(&dir, "");
    let error = load_with(&[
        ("CONFIG_FILE", path.as_str()),
        ("ENABLE_EMAIL_FORWARDING", "maybe"),
    ])
    .expect_err("must be rejected");
    assert!(
        error.to_string().contains("ENABLE_EMAIL_FORWARDING"),
        "unexpected error: {error}"
    );
}
