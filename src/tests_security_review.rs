//! Security regression tests covering DCV/reserved local parts, quota DoS &
//! eviction boundaries, password throttling, Host allowlist / DNS rebinding,
//! plus-addressing in unauthenticated mode, and schema/config hardening.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tower::ServiceExt;

use crate::config::{AuthConfig, AuthMode, Config};
use crate::forward::Forwarder;
use crate::http::{self, AppState, MailEvent};
use crate::smtp;
use crate::store::{DeliveryPlan, Store, StoreError};
use crate::tests::{test_config, test_config_with_auth};

fn raw(subject: &str, body: &str) -> Vec<u8> {
    format!("From: a@b.test\r\nTo: x@example.org\r\nSubject: {subject}\r\n\r\n{body}\r\n")
        .into_bytes()
}

/// Inverted F1a (S1): reserved local parts (and +tag aliases) are never delivered
/// to a public inbox and cannot be read through the API.
#[test]
fn regression_s1_reserved_local_parts_rejected_for_delivery_and_read() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;
    for lp in [
        "postmaster",
        "abuse",
        "admin",
        "administrator",
        "hostmaster",
        "webmaster",
        "root",
        "security",
        "ssladmin",
        "info",
        "postmaster+dcv",
        "admin+tag",
    ] {
        assert!(
            matches!(
                store.resolve_delivery_plan(lp, t0),
                Err(StoreError::ReservedLocalPart(_))
            ),
            "{lp}: delivery plan must reject reserved local part"
        );
        assert!(
            matches!(
                store.ingest_message(
                    lp,
                    "ca@example.net",
                    &format!("{lp}@example.org"),
                    &raw("secret", "token=XYZ"),
                    t0,
                ),
                Err(StoreError::ReservedLocalPart(_))
            ),
            "{lp}: ingest must reject reserved local part"
        );
        assert!(
            matches!(
                store.get_inbox("random-attacker", lp, t0 + 1),
                Err(StoreError::ReservedLocalPart(_))
            ),
            "{lp}: get_inbox must reject reserved local part"
        );
    }
}

/// Inverted F1b (S1): CA/B Forum constructed DCV mailboxes cannot be locked or
/// claimed as permanent addresses by any user.
#[test]
fn regression_s1_dcv_mailboxes_cannot_be_locked_or_permanent() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;
    for lp in [
        "admin",
        "administrator",
        "hostmaster",
        "webmaster",
        "root",
        "security",
        "ssladmin",
        "info",
        "admin+ca",
    ] {
        assert!(
            matches!(
                store.lock_address("attacker", "Attacker", lp, None, t0),
                Err(StoreError::ReservedLocalPart(_))
            ),
            "{lp}: must not be lockable"
        );
        if !lp.contains('+') {
            assert!(
                matches!(
                    store.create_permanent_address("attacker", "Attacker", Some(lp), "short", t0),
                    Err(StoreError::ReservedLocalPart(_))
                ),
                "{lp}: must not be claimable as permanent"
            );
        }
    }
}

/// S1 at SMTP RCPT: reserved / DCV recipients (including +tag) get 550 5.1.1 immediately.
#[tokio::test]
async fn regression_s1_smtp_rcpt_rejects_reserved_local_parts() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let store = Store::open(cfg.clone()).unwrap();
    let forwarder = Forwarder::new(cfg.clone());
    let tls = Arc::new(RwLock::new(None));
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = smtp::serve(listener, cfg, store, tls, events_tx, forwarder).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    reader
        .get_mut()
        .write_all(b"HELO test.example\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    reader
        .get_mut()
        .write_all(b"MAIL FROM:<ca@example.net>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    for rcpt in [
        "admin@example.org",
        "hostmaster@example.org",
        "postmaster@example.org",
        "webmaster+dcv@example.org",
    ] {
        reader
            .get_mut()
            .write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("550 5.1.1"),
            "expected 550 5.1.1 for {rcpt}, got {line:?}"
        );
    }
}

/// Inverted F2 (S2): unclaimed-mail quota evicts oldest unclaimed mail (FIFO) so
/// a spammer cannot DoS public reception for 24h, while owned and password-locked
/// mailboxes are never evicted by unclaimed traffic.
#[test]
fn regression_s2_unclaimed_quota_evicts_fifo_and_protects_locked_mail() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    let cfg = Arc::new(cfg);
    let store = Store::open(cfg.clone()).unwrap();
    let t0 = 1_700_000_000;

    // A password-locked mailbox (owner_id = NULL, lock_password_hash != NULL) must NOT be evicted.
    store
        .lock_address("anonymous", "A", "pwvault", Some("supersecretpw"), t0)
        .unwrap();
    let (vault_msg, _) = store
        .ingest_message(
            "pwvault",
            "bank@x.test",
            "pwvault@example.org",
            &raw("Vault OTP", "secret"),
            t0,
        )
        .unwrap();

    // Flood beyond max_unclaimed_messages (50).
    for i in 0..(cfg.max_unclaimed_messages + 25) {
        store
            .ingest_message(
                &format!("junk{i}"),
                "spam@x.test",
                "j@example.org",
                &raw("x", "x"),
                t0 + i as i64,
            )
            .expect("unclaimed pool must evict oldest instead of DoSing public mail");
    }

    // Legitimate public mail is still accepted immediately and 23h later.
    store
        .ingest_message(
            "legit-user-box",
            "bank@x.test",
            "v@example.org",
            &raw("OTP", "123456"),
            t0 + 1000,
        )
        .expect("legit public mail must be accepted");
    store
        .ingest_message(
            "legit2",
            "bank@x.test",
            "v@example.org",
            &raw("OTP", "1"),
            t0 + 23 * 3600,
        )
        .expect("legit public mail 23h later must be accepted");

    // Password-locked mail survived untouched.
    let (_v, vault_msgs) = store
        .get_inbox_with_password("anonymous", "pwvault", Some("supersecretpw"), t0 + 1001)
        .unwrap();
    assert_eq!(vault_msgs.len(), 1);
    assert_eq!(vault_msgs[0].id, vault_msg);
}

/// Inverted F3 (S4): outsiders cannot evict the owner's mail from a locked or
/// permanent inbox; once full, new mail is rejected with StorageFull (452).
#[test]
fn regression_s4_outsider_cannot_evict_owner_mail() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir); // max_messages_per_address = 20
    let store = Store::open(cfg.clone()).unwrap();
    let t0 = 1_700_000_000;
    store
        .lock_address("alice", "Alice", "alicebox", None, t0)
        .unwrap();
    store
        .ingest_message(
            "alicebox",
            "bank@x.test",
            "alicebox@example.org",
            &raw("Reset link", "https://bank/reset?t=1"),
            t0,
        )
        .unwrap();

    let mut refused = 0usize;
    for _ in 0..cfg.max_messages_per_address {
        match store.ingest_message(
            "alicebox",
            "spam@x.test",
            "alicebox@example.org",
            &raw("spam", "x"),
            t0 + 1,
        ) {
            Ok(_) => {}
            Err(StoreError::StorageFull) => refused += 1,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert!(refused >= 1, "excess mail to owned inbox must be refused");
    let (_v, msgs) = store.get_inbox("alice", "alicebox", t0 + 2).unwrap();
    assert_eq!(msgs.len(), cfg.max_messages_per_address);
    assert!(
        msgs.iter().any(|m| m.subject == "Reset link"),
        "owner's original message must survive spam flood"
    );
}

/// Inverted F4 (B1): `size_bytes` stores and reports the real uncompressed
/// message size while `storage_stats` tracks compressed on-disk blob size.
#[test]
fn regression_b1_size_bytes_reports_uncompressed_size() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(test_config(&dir)).unwrap();
    let t0 = 1_700_000_000;
    let body = "A".repeat(500_000);
    let raw_msg = raw("big", &body);
    let expected_raw_len = raw_msg.len() as i64;
    let (msg_id, _) = store
        .ingest_message("sizebox", "a@b.test", "s@example.org", &raw_msg, t0)
        .unwrap();
    let (_v, msgs) = store.get_inbox("u", "sizebox", t0 + 1).unwrap();
    assert_eq!(msgs[0].size_bytes, expected_raw_len);
    assert!(msgs[0].size_bytes > 500_000);

    let detail = store.read_message("u", &msg_id, None, t0 + 2).unwrap();
    assert_eq!(detail.size_bytes, expected_raw_len);

    // On-disk stats still reflect the compressed blob size (< 10 KiB for 500 KB of 'A').
    let (count, disk_bytes) = store.storage_totals().unwrap();
    assert_eq!(count, 1);
    assert!(disk_bytes < 10_000);
    assert_eq!(store.table_message_totals(), (count, disk_bytes));
}

/// Inverted F5 (S6): lock passwords require >= 10 chars and repeated wrong guesses
/// trigger exponential backoff lockout that blocks further attempts (even correct
/// guesses during the lockout window) until cooldown elapses.
#[test]
fn regression_s6_password_min_length_and_bruteforce_lockout() {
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

    // 4-char (and 9-char) passwords are rejected.
    assert!(matches!(
        store.lock_address("anonymous", "A", "vault", Some("zzzz"), t0),
        Err(StoreError::InvalidLocalPart(_))
    ));
    assert!(matches!(
        store.lock_address("anonymous", "A", "vault", Some("ninechars"), t0),
        Err(StoreError::InvalidLocalPart(_))
    ));

    // 10-char password succeeds.
    store
        .lock_address("anonymous", "A", "vault", Some("tencharspw"), t0)
        .unwrap();

    // Repeated wrong guesses hit PasswordRateLimited before 30 attempts.
    let mut rate_limited = false;
    for i in 0..30 {
        match store.get_inbox_with_password(
            "anonymous",
            "vault",
            Some(&format!("guess-{i}")),
            t0 + 1,
        ) {
            Err(StoreError::WrongPassword) => {}
            Err(StoreError::PasswordRateLimited(wait)) => {
                assert!(wait >= 1);
                rate_limited = true;
                break;
            }
            other => panic!("unexpected result on attempt {i}: {other:?}"),
        }
    }
    assert!(rate_limited, "brute-force attempts must trigger lockout");

    // During lockout at t0 + 1, even the right password is rejected without running Argon2.
    assert!(matches!(
        store.get_inbox_with_password("anonymous", "vault", Some("tencharspw"), t0 + 1),
        Err(StoreError::PasswordRateLimited(_))
    ));

    // Once cooldown expires, the correct password succeeds and resets the failure counter.
    assert!(
        store
            .get_inbox_with_password("anonymous", "vault", Some("tencharspw"), t0 + 10)
            .is_ok()
    );
}

/// Inverted F6 (S5): foreign `Host` headers are rejected on both POST and GET,
/// blocking DNS rebinding even in `AUTH_MODE=none`, while allowlisted hosts
/// (loopback, PUBLIC_ORIGIN, and `ALLOWED_HOSTS`) continue to work.
#[tokio::test]
async fn regression_s5_dns_rebinding_blocked_by_host_allowlist() {
    let dir = TempDir::new().unwrap();
    let mut cfg = (*test_config(&dir)).clone();
    cfg.auth.mode = AuthMode::None;
    cfg.allowed_hosts = vec!["inbox.tailnet.ts.net".to_string()];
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

    // Attacker-controlled Host rejected on POST (DNS rebinding write).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/addresses/generate")
                .header("host", "rebind.attacker.test:18025")
                .header("origin", "http://rebind.attacker.test:18025")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);

    // Attacker-controlled Host rejected on GET (DNS rebinding read).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/addresses/somebox")
                .header("host", "rebind.attacker.test:18025")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);

    // Duplicate Host header rejected with 400.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("host", "127.0.0.1:18025")
                .header("host", "rebind.attacker.test:18025")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Allowlisted loopback and ALLOWED_HOSTS entries work normally.
    for host in [
        "127.0.0.1:18025",
        "inbox.example.org",
        "inbox.tailnet.ts.net:8443",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/me")
                    .header("host", host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected OK for host {host}");
    }
}

/// Inverted F7 (S7): in `AUTH_MODE=none`, `base+tag` of a password-locked base
/// routes into `base` and stays protected by `base`'s password.
#[test]
fn regression_s7_none_mode_plus_tag_routes_to_password_locked_base() {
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
    store
        .lock_address("anonymous", "A", "vault", Some("s3cretpassword"), t0)
        .unwrap();

    // Delivery plan routes `vault+bank` to `vault`.
    let plan = store.resolve_delivery_plan("vault+bank", t0).unwrap();
    match plan {
        DeliveryPlan::Deliver {
            routed_local_part, ..
        } => assert_eq!(routed_local_part, "vault"),
        _ => panic!("expected Deliver plan"),
    }

    // Store message under routed local_part (`vault`), then read via `vault+bank`.
    store
        .ingest_message(
            "vault",
            "bank@x.test",
            "vault+bank@example.org",
            &raw("OTP", "999"),
            t0,
        )
        .unwrap();

    // Reading `vault+bank` without password is denied.
    assert!(matches!(
        store.get_inbox("anonymous", "vault+bank", t0 + 1),
        Err(StoreError::PasswordRequired)
    ));
    // Locking `vault+bank` independently is denied (wrong password fails at gate;
    // even the base password cannot create a separate lock row for `vault+bank`).
    assert!(matches!(
        store.lock_address("anonymous", "A", "vault+bank", Some("attackerpass"), t0 + 1),
        Err(StoreError::WrongPassword)
    ));
    assert!(matches!(
        store.lock_address(
            "anonymous",
            "A",
            "vault+bank",
            Some("s3cretpassword"),
            t0 + 1
        ),
        Err(StoreError::LockedByOther)
    ));
    // Reading `vault+bank` with the vault password succeeds and opens `vault`.
    let (view, msgs) = store
        .get_inbox_with_password("anonymous", "vault+bank", Some("s3cretpassword"), t0 + 1)
        .unwrap();
    assert_eq!(view.local_part, "vault");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].subject, "OTP");
}

/// Additional regressions for B5, B6, B8, B10, S5 non-loopback header guard, and v6->v7 migration.
#[test]
fn regression_config_guards_accept_encoding_and_envelope_control_chars() {
    let load = |pairs: &[(&str, &str)]| {
        let map: HashMap<&str, String> =
            pairs.iter().map(|(k, v)| (*k, (*v).to_string())).collect();
        Config::load_from(|k| map.get(k).cloned())
    };

    // B5: AUTH_NONE_ALLOW_NON_LOOPBACK uses strict flag parsing ("on" accepted, typos rejected).
    let cfg_on = load(&[
        ("CONFIG_FILE", ""),
        ("AUTH_MODE", "none"),
        ("HTTP_BIND", "0.0.0.0:18025"),
        ("AUTH_NONE_ALLOW_NON_LOOPBACK", "on"),
    ])
    .expect("'on' should be accepted");
    assert!(cfg_on.auth.allow_non_loopback);
    assert!(
        load(&[
            ("CONFIG_FILE", ""),
            ("AUTH_NONE_ALLOW_NON_LOOPBACK", "yess"),
        ])
        .is_err(),
        "typo in AUTH_NONE_ALLOW_NON_LOOPBACK must fail loudly"
    );

    // S5: AUTH_MODE=header on non-loopback bind requires INTERNAL_AUTH_TOKEN unless opted out.
    assert!(
        load(&[
            ("CONFIG_FILE", ""),
            ("AUTH_MODE", "header"),
            ("HTTP_BIND", "0.0.0.0:18025"),
        ])
        .is_err()
    );
    assert!(
        load(&[
            ("CONFIG_FILE", ""),
            ("AUTH_MODE", "header"),
            ("HTTP_BIND", "0.0.0.0:18025"),
            ("INTERNAL_AUTH_TOKEN", "strong-secret"),
        ])
        .is_ok()
    );
    assert!(
        load(&[
            ("CONFIG_FILE", ""),
            ("AUTH_MODE", "header"),
            ("HTTP_BIND", "0.0.0.0:18025"),
            ("AUTH_HEADER_ALLOW_NO_INTERNAL_TOKEN", "1"),
        ])
        .is_ok()
    );

    // B6: invalid zero/negative limits are rejected.
    for (k, v) in [
        ("MAX_CONNS_PER_IP", "0"),
        ("MAX_MSGS_PER_IP_PER_MIN", "0"),
        ("MAX_MSGS_PER_IP_PER_DAY", "0"),
        ("MAX_LOCKS_PER_USER", "0"),
        ("IDLE_UNLOCKED_TTL_SECS", "-1"),
    ] {
        assert!(
            load(&[("CONFIG_FILE", ""), (k, v)]).is_err(),
            "{k}={v} must fail validation"
        );
    }

    // B8: Accept-Encoding q-value parsing respects gzip;q=0.
    assert!(!http::accepts_gzip("gzip;q=0"));
    assert!(!http::accepts_gzip("br, gzip; q=0.000, *;q=1"));
    assert!(http::accepts_gzip("gzip"));
    assert!(http::accepts_gzip("deflate, gzip;q=0.5"));
    assert!(http::accepts_gzip("*;q=0.8"));
    assert!(!http::accepts_gzip("*;q=0"));

    // B10: control characters inside MAIL FROM / RCPT TO are rejected.
    assert!(smtp::parse_envelope_addr("FROM:<a\rb@example.net>", "FROM:").is_none());
    assert!(smtp::parse_envelope_addr("TO:<user\x00@example.org>", "TO:").is_none());
    assert_eq!(
        smtp::parse_envelope_addr("FROM:<ok@example.net>", "FROM:").as_deref(),
        Some("ok@example.net")
    );
}

/// B1 migration test: an existing schema v6 database upgrades cleanly to v7,
/// backfilling `disk_bytes` and updating `storage_stats` triggers.
#[test]
fn regression_b1_schema_v6_migrates_to_v7() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    std::fs::create_dir_all(cfg.blobs_dir()).unwrap();

    // Create a minimal v6 database without `disk_bytes`.
    {
        let conn = Connection::open(cfg.db_path()).unwrap();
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
            CREATE TABLE storage_stats (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                msg_count INTEGER NOT NULL,
                msg_bytes INTEGER NOT NULL
            );
            CREATE TABLE tombstones (
                local_part TEXT PRIMARY KEY,
                former_owner_id TEXT NOT NULL,
                released_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            INSERT INTO storage_stats (id, msg_count, msg_bytes) VALUES (1, 1, 420);
            INSERT INTO addresses (id, local_part, created_at, last_activity_at) VALUES (1, 'legacy', 1700000000, 1700000000);
            INSERT INTO messages (id, address_id, received_at, size_bytes, envelope_from, envelope_to, header_from, header_to, subject, snippet)
                VALUES ('00000000-0000-0000-0000-000000000001', 1, 1700000000, 420, 'a@b', 'legacy@example.org', 'a@b', 'legacy@example.org', 'Old', 'Old');
            PRAGMA user_version = 6;
            ",
        )
        .unwrap();
    }

    let store = Store::open(cfg.clone()).unwrap();
    assert_eq!(store.storage_totals().unwrap(), (1, 420));
    assert_eq!(store.table_message_totals(), (1, 420));

    // Ingesting a new highly compressible message tracks compressed disk_bytes in storage_stats
    // while reporting raw size_bytes in the message summary.
    let big = raw("New", &"Z".repeat(200_000));
    store
        .ingest_message("legacy", "a@b", "legacy@example.org", &big, 1_700_000_010)
        .unwrap();
    let (cnt, bytes) = store.storage_totals().unwrap();
    assert_eq!(cnt, 2);
    assert!(
        bytes < 10_000,
        "disk stats should use compressed disk_bytes, got {bytes}"
    );
    assert_eq!(store.table_message_totals(), (cnt, bytes));
}
