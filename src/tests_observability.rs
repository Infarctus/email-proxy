//! Observability endpoint tests: `/healthz` and `/metrics`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tower::ServiceExt;

use crate::config::{AuthConfig, Config};
use crate::forward::Forwarder;
use crate::http::{self, AppState, MailEvent};
use crate::metrics::Metrics;
use crate::smtp;
use crate::store::Store;
use crate::tests::test_config_with_auth;

fn token_config(dir: &TempDir, token: &str) -> Arc<Config> {
    let mut cfg = (*test_config_with_auth(dir, AuthConfig::default())).clone();
    cfg.internal_auth_token = Some(token.to_string());
    Arc::new(cfg)
}

#[tokio::test]
async fn healthz_reports_healthy_and_smtp_down() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config_with_auth(&dir, AuthConfig::default());
    let store = Store::open(cfg.clone()).unwrap();
    store.health_check().unwrap();

    let alive = Arc::new(AtomicBool::new(true));
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        Forwarder::new(cfg.clone()),
        broadcast::channel::<MailEvent>(16).0,
        alive.clone(),
    ));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"ok");

    alive.store(false, Ordering::Relaxed);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"smtp down");
}

#[tokio::test]
async fn metrics_requires_auth_and_reflects_smtp_and_storage() {
    let dir = TempDir::new().unwrap();
    let cfg = token_config(&dir, "metrics-secret");
    let store = Store::open(cfg.clone()).unwrap();
    let metrics = Metrics::new();
    let forwarder = Forwarder::with_metrics(cfg.clone(), metrics.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);
    let smtp_alive = Arc::new(AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    let srv_fwd = forwarder.clone();
    let srv_metrics = metrics.clone();
    let srv_events = events_tx.clone();
    tokio::spawn(async move {
        let _ = smtp::serve_with_metrics(
            listener,
            srv_cfg,
            srv_store,
            Arc::new(std::sync::RwLock::new(None)),
            srv_events,
            srv_fwd,
            srv_metrics,
        )
        .await;
    });

    // Deliver one real message through SMTP.
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    reader
        .get_mut()
        .write_all(b"EHLO sender.example\r\n")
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
        .write_all(b"MAIL FROM:<bot@sender.example>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    reader
        .get_mut()
        .write_all(b"RCPT TO:<metrics@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));
    reader
        .get_mut()
        .write_all(
            b"From: Bot <bot@sender.example>\r\nTo: metrics@example.org\r\nSubject: Metrics\r\n\r\nhello metrics\r\n.\r\n",
        )
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "unexpected reply: {line}");

    let app = http::router(AppState::with_metrics(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        smtp_alive,
        metrics.clone(),
    ));

    // Missing and invalid credentials are rejected.
    for request in [
        Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/metrics")
            .header("x-internal-auth", "wrong")
            .body(Body::empty())
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("x-internal-auth", "metrics-secret")
                .header("x-auth-user", "111111")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );

    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();

    assert!(text.contains("email_proxy_smtp_up 1\n"), "{text}");
    assert!(
        text.contains("email_proxy_smtp_messages_ingested_total 1\n"),
        "{text}"
    );
    assert!(
        text.contains("email_proxy_storage_messages_total 1\n"),
        "{text}"
    );
    assert!(text.contains("email_proxy_storage_bytes_total "), "{text}");
    assert!(
        text.contains("# TYPE email_proxy_smtp_up gauge\n"),
        "{text}"
    );

    // Every non-comment exposition line is a valid, prefixed sample.
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        assert!(
            line.starts_with("email_proxy_") && line.contains(' '),
            "invalid Prometheus sample line: {line}"
        );
    }
}

#[test]
fn expired_password_locked_messages_are_rejected_and_purged_before_sweep() {
    let dir = TempDir::new().unwrap();
    let auth = AuthConfig {
        mode: crate::config::AuthMode::None,
        ..AuthConfig::default()
    };
    let cfg = test_config_with_auth(&dir, auth);
    let store = Store::open(cfg.clone()).unwrap();
    let t0 = 1_700_000_000;
    let expired_at = t0 + cfg.lock_duration_secs + 1;

    for (lp, op) in [
        ("exp-read", "read"),
        ("exp-raw", "raw"),
        ("exp-ext", "extend"),
        ("exp-del", "delete"),
    ] {
        store
            .lock_address("anonymous", "Anonymous", lp, Some("s3cr3tpass"), t0)
            .unwrap();
        // Ingest shortly before the lock expires so the message itself is still
        // live (`m.expires_at > expired_at`) while `a.locked_until <= expired_at`.
        let (msg_id, _) = store
            .ingest_message(
                lp,
                "sender@example.com",
                &format!("{lp}@example.org"),
                b"Subject: secret\r\n\r\nbody",
                expired_at - 60,
            )
            .unwrap();
        let blob = store.blob_path(&msg_id);
        assert!(blob.exists());

        // Before expiry, valid password succeeds; after expiry, every message op
        // immediately returns NotFound and purges the lock/blob without waiting for sweep().
        match op {
            "read" => {
                let err = store
                    .read_message("anonymous", &msg_id, Some("s3cr3tpass"), expired_at)
                    .unwrap_err();
                assert!(matches!(err, crate::store::StoreError::NotFound), "{err:?}");
            }
            "raw" => {
                let err = store
                    .get_raw_message_encoded(
                        "anonymous",
                        &msg_id,
                        false,
                        Some("s3cr3tpass"),
                        expired_at,
                    )
                    .unwrap_err();
                assert!(matches!(err, crate::store::StoreError::NotFound), "{err:?}");
            }
            "extend" => {
                let err = store
                    .extend_message("anonymous", &msg_id, Some("s3cr3tpass"), expired_at)
                    .unwrap_err();
                assert!(matches!(err, crate::store::StoreError::NotFound), "{err:?}");
            }
            "delete" => {
                let err = store
                    .delete_message("anonymous", &msg_id, Some("s3cr3tpass"), expired_at)
                    .unwrap_err();
                assert!(matches!(err, crate::store::StoreError::NotFound), "{err:?}");
            }
            _ => unreachable!(),
        }
        assert!(
            !blob.exists(),
            "blob for expired password-locked message ({op}) must be unlinked immediately"
        );
    }
}

#[test]
fn store_rejects_newer_schema_version_on_downgrade() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config_with_auth(&dir, AuthConfig::default());
    let store = Store::open(cfg.clone()).unwrap();
    drop(store);

    let conn = rusqlite::Connection::open(cfg.db_path()).unwrap();
    conn.pragma_update(None, "user_version", 999i64).unwrap();
    drop(conn);

    let err = match Store::open(cfg) {
        Ok(_) => panic!("downgrading against a newer schema must fail"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("v999") && err.to_string().contains("upgrade email-proxy"),
        "unexpected error: {err}"
    );
}

#[test]
fn invalid_numeric_env_var_fails_loudly_while_blank_defers() {
    let err = Config::load_from(|key| match key {
        "CONFIG_FILE" => Some(String::new()),
        "MAX_MESSAGE_BYTES" => Some("15MiB".to_string()),
        _ => None,
    })
    .expect_err("unit suffix in numeric env var must fail startup");
    assert!(
        err.to_string().contains("MAX_MESSAGE_BYTES") && err.to_string().contains("15MiB"),
        "unexpected error: {err}"
    );

    let ok = Config::load_from(|key| match key {
        "CONFIG_FILE" => Some(String::new()),
        "MAX_MESSAGE_BYTES" => Some("   ".to_string()),
        _ => None,
    })
    .expect("blank numeric env var should defer to default");
    assert_eq!(ok.max_message_bytes, 15 * 1024 * 1024);
}

#[tokio::test]
async fn smtp_size_metric_received_header_and_graceful_shutdown() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config_with_auth(&dir, AuthConfig::default());
    let store = Store::open(cfg.clone()).unwrap();
    let metrics = Metrics::new();
    let forwarder = Forwarder::with_metrics(cfg.clone(), metrics.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(16);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(smtp::serve_with_shutdown(
        listener,
        cfg.clone(),
        store.clone(),
        Arc::new(std::sync::RwLock::new(None)),
        events_tx,
        forwarder,
        metrics.clone(),
        shutdown_rx,
    ));

    let stream = TcpStream::connect(addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    w.write_all(b"EHLO test.local\r\n").await.unwrap();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }

    // 1. Oversized declared SIZE= parameter must reject with 552 and increment too_large metric.
    w.write_all(b"MAIL FROM:<big@sender.test> SIZE=999999999\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("552 "), "expected 552, got {line}");

    // 2. Normal delivery must prepend an RFC 5321 Received: header.
    w.write_all(b"MAIL FROM:<alice@sender.test>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    w.write_all(b"RCPT TO:<trace@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    w.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    w.write_all(b"From: alice@sender.test\r\nSubject: Trace\r\n\r\nhello\r\n.\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));

    w.write_all(b"QUIT\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    // 3. Shutdown signal cleanly terminates the SMTP listener.
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), srv)
        .await
        .expect("SMTP server should exit promptly on shutdown")
        .unwrap()
        .unwrap();

    let rendered = metrics.render_prometheus(true, 1, 100);
    assert!(
        rendered.contains("email_proxy_smtp_messages_rejected_total{reason=\"too_large\"} 1\n"),
        "{rendered}"
    );

    let (_, msgs) = store.get_inbox("u1", "trace", Store::now_secs()).unwrap();
    assert_eq!(msgs.len(), 1);
    let raw = store
        .get_raw_message("u1", &msgs[0].id, None, Store::now_secs())
        .unwrap();
    let raw_str = String::from_utf8(raw).unwrap();
    assert!(
        raw_str.starts_with("Received: from [127.0.0.1] by mx.example.org with ESMTP; "),
        "missing Received header: {raw_str}"
    );
}
