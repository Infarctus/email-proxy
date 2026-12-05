use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tokio::sync::broadcast;
use tower::ServiceExt;

use crate::config::Config;
use crate::forward::{self, Forwarder};
use crate::http::{self, AppState, MailEvent};
use crate::store::Store;

fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn load_config(pairs: &[(&str, &str)]) -> Config {
    let map: HashMap<&str, String> = pairs
        .iter()
        .map(|(key, value)| (*key, (*value).to_string()))
        .collect();
    Config::load_from(|key| map.get(key).cloned()).expect("config should load")
}

async fn me_json(extra: &[(&str, &str)]) -> serde_json::Value {
    init_crypto();
    let dir = TempDir::new().expect("temp dir");
    let data_dir = dir.path().join("data");
    let data_dir = data_dir.to_string_lossy().into_owned();

    let mut pairs: Vec<(&str, &str)> = vec![("CONFIG_FILE", ""), ("DATA_DIR", &data_dir)];
    pairs.extend_from_slice(extra);
    let config = Arc::new(load_config(&pairs));
    let store = Store::open(config.clone()).expect("store");
    let app = http::router(AppState::new(
        config.clone(),
        store,
        Forwarder::new(config),
        broadcast::channel::<MailEvent>(16).0,
        Arc::new(AtomicBool::new(true)),
    ));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("x-auth-user", "u1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&body).expect("json")
}

#[tokio::test]
async fn me_reports_raw_ttls_and_avoids_zero_legacy_units() {
    let me = me_json(&[
        ("UNREAD_TTL_SECS", "1800"),
        ("READ_TTL_SECS", "900"),
        ("PERMANENT_UNREAD_TTL_SECS", "7200"),
        ("PERMANENT_READ_TTL_SECS", "1800"),
        ("LOCK_DURATION_SECS", "3600"),
        ("MAX_LOCK_HORIZON_SECS", "7200"),
        ("TOMBSTONE_TTL_SECS", "10800"),
    ])
    .await;

    assert_eq!(me["unread_ttl_secs"], 1800);
    assert_eq!(me["read_ttl_secs"], 900);
    assert_eq!(me["permanent_unread_ttl_secs"], 7200);
    assert_eq!(me["permanent_read_ttl_secs"], 1800);
    assert_eq!(me["lock_duration_secs"], 3600);
    assert_eq!(me["max_lock_horizon_secs"], 7200);
    assert_eq!(me["tombstone_ttl_secs"], 10800);

    // Positive sub-hour/sub-day TTLs must not display as 0.
    assert_eq!(me["unread_ttl_hours"], 1);
    assert_eq!(me["read_ttl_hours"], 1);
    assert_eq!(me["permanent_unread_ttl_days"], 1);
    assert_eq!(me["permanent_read_ttl_hours"], 1);
    assert_eq!(me["lock_days"], 1);
    assert_eq!(me["max_lock_days"], 1);
}

#[tokio::test]
async fn me_keeps_default_legacy_ttl_fields_unchanged() {
    let me = me_json(&[]).await;

    assert_eq!(me["unread_ttl_secs"], 24 * 3600);
    assert_eq!(me["read_ttl_secs"], 4 * 3600);
    assert_eq!(me["permanent_unread_ttl_secs"], 7 * 86400);
    assert_eq!(me["permanent_read_ttl_secs"], 24 * 3600);
    assert_eq!(me["lock_duration_secs"], 7 * 86400);
    assert_eq!(me["max_lock_horizon_secs"], 7 * 86400);
    assert_eq!(me["tombstone_ttl_secs"], 90 * 86400);

    assert_eq!(me["unread_ttl_hours"], 24);
    assert_eq!(me["read_ttl_hours"], 4);
    assert_eq!(me["permanent_unread_ttl_days"], 7);
    assert_eq!(me["permanent_read_ttl_hours"], 24);
    assert_eq!(me["lock_days"], 7);
    assert_eq!(me["max_lock_days"], 7);
}

#[test]
fn discord_footer_formats_default_and_custom_ttls() {
    assert_eq!(
        forward::discord_footer_text(true, false, 7 * 86400, 24 * 3600, 24 * 3600, 4 * 3600),
        "Email Proxy · Permanent (copy kept: 7d unread / 24h read)"
    );
    assert_eq!(
        forward::discord_footer_text(false, false, 7 * 86400, 24 * 3600, 24 * 3600, 4 * 3600),
        "Email Proxy · Temporary locked (copy kept: 24h unread / 4h read)"
    );
    assert_eq!(
        forward::discord_footer_text(true, false, 3 * 86400, 12 * 3600, 24 * 3600, 4 * 3600),
        "Email Proxy · Permanent (copy kept: 3d unread / 12h read)"
    );
    assert_eq!(
        forward::discord_footer_text(false, false, 7 * 86400, 24 * 3600, 90 * 60, 30 * 60),
        "Email Proxy · Temporary locked (copy kept: 90m unread / 30m read)"
    );
    assert_eq!(
        forward::discord_footer_text(true, true, 7 * 86400, 24 * 3600, 24 * 3600, 4 * 3600),
        "Email Proxy · Permanent (forwarded & deleted, no copy)"
    );
}

#[test]
fn internal_token_comparison_uses_constant_time_helper() {
    assert!(http::constant_time_eq(b"secret", b"secret"));
    assert!(!http::constant_time_eq(b"secret", b"secreT"));
    assert!(!http::constant_time_eq(b"secret", b"secret-longer"));
    assert!(!http::constant_time_eq(b"", b"x"));
    assert!(http::constant_time_eq(b"", b""));
}

#[cfg(unix)]
#[test]
fn config_permission_warning_is_computed_during_load() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("temp dir");
    let secret_path = dir.path().join("config.toml");
    std::fs::write(
        &secret_path,
        "[security]\ninternal_auth_token = \"secret\"\n",
    )
    .expect("write");
    let secret_path = secret_path.to_string_lossy().into_owned();

    let set_mode = |mode: u32| {
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(mode))
            .expect("chmod");
    };

    set_mode(0o644);
    let config = load_config(&[("CONFIG_FILE", &secret_path)]);
    let warning = config
        .config_permissions_warning
        .expect("world-readable secret file should warn");
    assert!(
        warning.contains("config.toml"),
        "unexpected warning: {warning}"
    );
    assert!(
        warning.contains("chmod 600"),
        "unexpected warning: {warning}"
    );

    // Tightening permissions while loading must suppress the warning.
    set_mode(0o600);
    let config = load_config(&[("CONFIG_FILE", &secret_path)]);
    assert!(config.config_permissions_warning.is_none());

    // A file without a secret is never nagged about, whatever its mode.
    let plain_path = dir.path().join("plain.toml");
    std::fs::write(&plain_path, "[server]\nlog = \"info\"\n").expect("write");
    let plain_path = plain_path.to_string_lossy().into_owned();
    std::fs::set_permissions(&plain_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let config = load_config(&[("CONFIG_FILE", &plain_path)]);
    assert!(config.config_permissions_warning.is_none());
}

#[tokio::test]
async fn forward_verify_disables_cloudflare_email_obfuscation_and_accepts_null_origin_form_post() {
    let dir = TempDir::new().expect("temp dir");
    let data_dir = dir.path().to_string_lossy().into_owned();
    let config = Arc::new(load_config(&[
        ("CONFIG_FILE", ""),
        ("DATA_DIR", &data_dir),
        ("PUBLIC_ORIGIN", "https://inbox.example.org"),
    ]));
    let store = Store::open(config.clone()).expect("open store");
    let now = Store::now_secs();

    let token = match store
        .prepare_email_verification("user-1", "alice@outside.test", now)
        .expect("prepare verification")
    {
        crate::store::VerifyPrep::SendToken { token, .. } => token,
        other => panic!("expected SendToken, got {other:?}"),
    };

    let (events_tx, _) = broadcast::channel::<MailEvent>(4);
    let app = http::router(AppState::new(
        config.clone(),
        store.clone(),
        Forwarder::new(config),
        events_tx,
        Arc::new(AtomicBool::new(true)),
    ));

    // 1. GET /forward/verify must wrap the card in Cloudflare's <!--email_off--> markers
    //    so strict CSP never leaves "[email protected]" placeholders undecoded.
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/forward/verify?token={token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(get_resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        axum::body::to_bytes(get_resp.into_body(), 65536)
            .await
            .expect("body")
            .to_vec(),
    )
    .expect("utf8");
    assert!(html.contains("<!--email_off-->"), "{html}");
    assert!(html.contains("<!--/email_off-->"), "{html}");
    assert!(html.contains("alice@outside.test"), "{html}");

    // 2. Foreign Origin or cross-site Sec-Fetch-Site must still be rejected on POST /forward/verify.
    let cross_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "https://evil.example")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token}&decision=confirm")))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "null")
                .header("sec-fetch-site", "cross-site")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token}&decision=confirm")))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // 3. Browser form POST from a Referrer-Policy: no-referrer page sends Origin: null
    //    (with Sec-Fetch-Site: same-origin, or without it on older browsers) and must succeed.
    let confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "null")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token}&decision=confirm")))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirm_html = String::from_utf8(
        axum::body::to_bytes(confirm.into_body(), 65536)
            .await
            .expect("body")
            .to_vec(),
    )
    .expect("utf8");
    assert!(confirm_html.contains("<!--email_off-->"), "{confirm_html}");
    assert!(
        confirm_html.contains("alice@outside.test"),
        "{confirm_html}"
    );
    assert!(
        store
            .is_email_verified_for_user("user-1", "alice@outside.test")
            .expect("verify state")
    );

    // Also verify bare Origin: null (older browser without Sec-Fetch-Site) works on /forward/verify
    // while authenticated API routes still reject bare Origin: null without Sec-Fetch-Site: same-origin.
    let token2 = match store
        .prepare_email_verification("user-2", "bob@outside.test", now)
        .expect("prepare verification 2")
    {
        crate::store::VerifyPrep::SendToken { token, .. } => token,
        other => panic!("expected SendToken, got {other:?}"),
    };
    let confirm_no_sfs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/forward/verify")
                .header("origin", "null")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={token2}&decision=confirm")))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(confirm_no_sfs.status(), StatusCode::OK);

    let api_null_without_sfs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/addresses/generate")
                .header("x-auth-user", "user-1")
                .header("origin", "null")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"short","lock":false}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(api_null_without_sfs.status(), StatusCode::FORBIDDEN);

    let api_null_with_same_origin = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/addresses/generate")
                .header("x-auth-user", "user-1")
                .header("origin", "null")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"short","lock":false}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(api_null_with_same_origin.status(), StatusCode::OK);
}
