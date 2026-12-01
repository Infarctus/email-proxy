use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_core::Stream;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, broadcast, mpsc};

use crate::config::{AuthMode, Config, is_valid_user_id};
use crate::forward::Forwarder;
use crate::mime::sanitize_filename;
use crate::store::{
    AddressView, ForwardingPatch, MessageDetail, MessageSummary, QuotaGuard, RawBlob, Store,
    StoreError, UserSettingsView,
};

const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const APP_CSS: &str = include_str!("../static/app.css");
const SSE_LIFETIME: Duration = Duration::from_secs(85);
const SSE_KEEPALIVE: Duration = Duration::from_secs(25);
const TEST_COOLDOWN: Duration = Duration::from_secs(60);
const TEST_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
pub(crate) const DASHBOARD_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailEventKind {
    Mail,
    Forwarded,
}

#[derive(Debug, Clone)]
pub struct MailEvent {
    pub kind: MailEventKind,
    pub local_part: String,
    pub owner_id: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Store,
    pub forwarder: Forwarder,
    pub events_tx: broadcast::Sender<MailEvent>,
    pub smtp_alive: Arc<AtomicBool>,
    pub sse_counts: Arc<Mutex<HashMap<String, usize>>>,
    pub test_cooldowns: Arc<Mutex<HashMap<String, Instant>>>,
    pub password_sem: Arc<Semaphore>,
}

impl AppState {
    pub fn new(
        config: Arc<Config>,
        store: Store,
        forwarder: Forwarder,
        events_tx: broadcast::Sender<MailEvent>,
        smtp_alive: Arc<AtomicBool>,
    ) -> Self {
        let password_sem = Arc::new(Semaphore::new(config.max_password_concurrency));
        Self {
            config,
            store,
            forwarder,
            events_tx,
            smtp_alive,
            sse_counts: Arc::new(Mutex::new(HashMap::new())),
            test_cooldowns: Arc::new(Mutex::new(HashMap::new())),
            password_sem,
        }
    }
}

struct SseGuard {
    counts: Arc<Mutex<HashMap<String, usize>>>,
    user_id: String,
}

impl Drop for SseGuard {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = map.get_mut(&self.user_id) {
            if *c <= 1 {
                map.remove(&self.user_id);
            } else {
                *c -= 1;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct AuthUser {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

impl ApiError {
    fn resp(status: StatusCode, msg: impl Into<String>) -> Response {
        (status, Json(Self { error: msg.into() })).into_response()
    }
}

fn map_store_error(err: StoreError) -> Response {
    match err {
        StoreError::InvalidLocalPart(m) | StoreError::InvalidTarget(m) => {
            ApiError::resp(StatusCode::BAD_REQUEST, m)
        }
        StoreError::ReservedLocalPart(lp) => {
            ApiError::resp(StatusCode::BAD_REQUEST, format!("'{lp}' is reserved"))
        }
        StoreError::Tombstoned => ApiError::resp(
            StatusCode::FORBIDDEN,
            "This permanent address was recently released and is in cooldown",
        ),
        StoreError::LockedByOther => ApiError::resp(
            StatusCode::FORBIDDEN,
            "This address is owned by another user",
        ),
        StoreError::OwnerRequired => ApiError::resp(
            StatusCode::FORBIDDEN,
            "Only the owner of a locked or permanent address can delete it",
        ),
        StoreError::NotFound => ApiError::resp(StatusCode::NOT_FOUND, "Not found"),
        StoreError::PermanentDisabled => ApiError::resp(
            StatusCode::FORBIDDEN,
            "Permanent addresses are disabled in unauthenticated mode",
        ),
        StoreError::PasswordRequired => ApiError::resp(StatusCode::FORBIDDEN, "Password required"),
        StoreError::WrongPassword => ApiError::resp(StatusCode::FORBIDDEN, "Incorrect password"),
        StoreError::Internal(msg) => {
            tracing::error!(error = %msg, "Internal error");
            ApiError::resp(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        }
        StoreError::LockLimitReached | StoreError::PermanentLimitReached => {
            ApiError::resp(StatusCode::TOO_MANY_REQUESTS, err.to_string())
        }
        StoreError::StorageFull => {
            ApiError::resp(StatusCode::INSUFFICIENT_STORAGE, err.to_string())
        }
        StoreError::Io(_) | StoreError::Db(_) => {
            tracing::error!(error = %err, "Internal storage error");
            ApiError::resp(StatusCode::INTERNAL_SERVER_ERROR, "Internal storage error")
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Return the value of `name` only when the header appears exactly once.
/// `HeaderMap::get` is first-value-wins, so a proxy chain that appends rather
/// than replaces an identity header would let a client-chosen value win;
/// duplicates are rejected instead.
fn single_header_value<'v>(headers: &'v HeaderMap, name: &str) -> Option<&'v HeaderValue> {
    let mut iter = headers.get_all(name).iter();
    let value = iter.next()?;
    iter.next().is_none().then_some(value)
}

/// `X-Inbox-Password` unlocks password-locked addresses (AUTH_MODE=none).
fn inbox_password(headers: &HeaderMap) -> Option<String> {
    single_header_value(headers, "x-inbox-password")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_user(headers: &HeaderMap, config: &Config) -> Result<AuthUser, Box<Response>> {
    let auth = &config.auth;

    if let Some(expected) = config.internal_auth_token.as_deref() {
        let matched = single_header_value(headers, &auth.internal_header)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|provided| ct_eq(provided.as_bytes(), expected.as_bytes()));
        if !matched {
            tracing::warn!(
                header = %auth.internal_header,
                "Rejected HTTP request with missing, invalid or duplicated internal auth header"
            );
            return Err(Box::new(ApiError::resp(
                StatusCode::UNAUTHORIZED,
                "Authentication required",
            )));
        }
    }

    // AUTH_MODE=none: serve every request as a single fixed user.
    if auth.mode == AuthMode::None {
        return Ok(AuthUser {
            id: auth.anonymous_user_id.clone(),
            name: auth.anonymous_user_name.clone(),
        });
    }

    let id = single_header_value(headers, &auth.user_header)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_valid_user_id(s))
        .ok_or_else(|| {
            Box::new(ApiError::resp(
                StatusCode::UNAUTHORIZED,
                "Authentication required",
            ))
        })?
        .to_string();

    let name = single_header_value(headers, &auth.name_header)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            percent_decode_str(s)
                .decode_utf8_lossy()
                .trim()
                .chars()
                .take(128)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("User {id}"));

    Ok(AuthUser { id, name })
}

/// CSRF guard for all state-changing endpoints (POST / PUT / DELETE).
fn verify_csrf(headers: &HeaderMap, config: &Config) -> Result<(), Box<Response>> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !matches!(sfs, "same-origin" | "none")
    {
        return Err(Box::new(ApiError::resp(
            StatusCode::FORBIDDEN,
            "Cross-site request blocked",
        )));
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        // Accept the Host-derived origin under both schemes so loopback http
        // deployments (e.g. AUTH_MODE=none on 127.0.0.1) work in a browser.
        // Cross-site pages cannot forge the Host header, so this stays safe.
        let host_matches = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| {
                origin.eq_ignore_ascii_case(&format!("https://{h}"))
                    || origin.eq_ignore_ascii_case(&format!("http://{h}"))
            });
        let allowed = origin == config.public_origin || host_matches;
        if !allowed {
            return Err(Box::new(ApiError::resp(
                StatusCode::FORBIDDEN,
                "Invalid request origin",
            )));
        }
    }
    Ok(())
}

async fn run_blocking<F, T>(f: F) -> Result<T, Box<Response>>
where
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => Err(Box::new(map_store_error(e))),
        Err(_) => Err(Box::new(ApiError::resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal worker error",
        ))),
    }
}

async fn run_blocking_with_password_permit<F, T>(
    sem: &Arc<Semaphore>,
    needs_permit: bool,
    f: F,
) -> Result<T, Box<Response>>
where
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
    T: Send + 'static,
{
    let _permit = if needs_permit {
        match sem.clone().acquire_owned().await {
            Ok(p) => Some(p),
            Err(_) => {
                return Err(Box::new(ApiError::resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal worker error",
                )));
            }
        }
    } else {
        None
    };
    run_blocking(f).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/app.css", get(app_css))
        .route("/api/me", get(get_me))
        .route("/api/events", get(sse_events))
        .route("/api/settings", get(get_settings).put(update_settings))
        .route("/api/settings/test", post(test_forwarding))
        .route("/api/addresses", get(list_addresses))
        .route("/api/addresses/generate", post(generate_address))
        .route("/api/permanent", post(create_permanent))
        .route(
            "/api/addresses/{local_part}",
            get(get_inbox).delete(delete_address),
        )
        .route("/api/addresses/{local_part}/lock", post(lock_address))
        .route("/api/addresses/{local_part}/extend", post(extend_lock))
        .route("/api/addresses/{local_part}/promote", post(promote_address))
        .route(
            "/api/addresses/{local_part}/forwarding",
            put(update_address_forwarding),
        )
        .route("/api/messages/{id}/read", post(read_message))
        .route("/api/messages/{id}/extend", post(extend_message))
        .route("/api/messages/{id}/html", get(get_message_html))
        .route("/api/messages/{id}/raw", get(download_raw))
        .route(
            "/api/messages/{id}/attachments/{idx}",
            get(download_attachment),
        )
        .route("/api/messages/{id}", delete(delete_message))
        .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Response {
    if state.smtp_alive.load(Ordering::Relaxed) {
        (StatusCode::OK, "ok").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "smtp down").into_response()
    }
}

async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = extract_user(&headers, &state.config) {
        return *resp;
    }
    let mut resp = Html(INDEX_HTML).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DASHBOARD_CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn app_js(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = extract_user(&headers, &state.config) {
        return *resp;
    }
    let mut resp = (StatusCode::OK, APP_JS).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn app_css(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = extract_user(&headers, &state.config) {
        return *resp;
    }
    let mut resp = (StatusCode::OK, APP_CSS).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

#[derive(Serialize)]
struct MeResponse {
    id: String,
    name: String,
    domain: String,
    auth_mode: String,
    unread_ttl_hours: i64,
    read_ttl_hours: i64,
    permanent_unread_ttl_days: i64,
    permanent_read_ttl_hours: i64,
    permanent_slots_max: usize,
    lock_days: i64,
    max_lock_days: i64,
    smtp_relay_configured: bool,
}

async fn get_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    no_store_json(MeResponse {
        id: user.id,
        name: user.name,
        domain: state.config.mail_domain.clone(),
        auth_mode: state.config.auth.mode.as_str().to_string(),
        unread_ttl_hours: state.config.unread_ttl_secs / 3600,
        read_ttl_hours: state.config.read_ttl_secs / 3600,
        permanent_unread_ttl_days: state.config.permanent_unread_ttl_secs / 86400,
        permanent_read_ttl_hours: state.config.permanent_read_ttl_secs / 3600,
        permanent_slots_max: if state.config.permanent_slots_enabled() {
            state.config.max_permanent_per_user
        } else {
            0
        },
        lock_days: state.config.lock_duration_secs / 86400,
        max_lock_days: state.config.max_lock_horizon_secs / 86400,
        smtp_relay_configured: state.forwarder.is_relay_configured(),
    })
}

// ---- User Forwarding Settings ----

async fn get_settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let store = state.store.clone();
    match run_blocking(move || store.get_user_settings(&user.id, Store::now_secs())).await {
        Ok(view) => no_store_json::<UserSettingsView>(view),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    default_forward_email: Option<String>,
    #[serde(default)]
    clear_email: bool,
    default_forward_webhook: Option<String>,
    #[serde(default)]
    clear_webhook: bool,
}

async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UpdateSettingsRequest>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    match run_blocking(move || {
        store.update_user_settings(
            &user.id,
            body.default_forward_email,
            body.clear_email,
            body.default_forward_webhook,
            body.clear_webhook,
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(view) => no_store_json::<UserSettingsView>(view),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct TestForwardingRequest {
    target: String, // "webhook" or "email"
}

#[derive(Serialize)]
struct TestForwardingResponse {
    ok: bool,
    message: String,
}

async fn test_forwarding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<TestForwardingRequest>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }

    if !matches!(body.target.as_str(), "webhook" | "email") {
        return ApiError::resp(
            StatusCode::BAD_REQUEST,
            "target must be 'webhook' or 'email'",
        );
    }

    let store = state.store.clone();
    let uid = user.id.clone();
    let (saved_email, saved_webhook) =
        match run_blocking(move || store.get_user_settings_raw(&uid)).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };

    match body.target.as_str() {
        "webhook" => {
            let Some(url) = saved_webhook else {
                return ApiError::resp(
                    StatusCode::BAD_REQUEST,
                    "Save a Discord webhook URL first before testing",
                );
            };
            if let Err(resp) =
                check_and_mark_test_cooldown(&state.test_cooldowns, &user.id, "webhook")
            {
                return *resp;
            }
            match state.forwarder.send_test_webhook(&url, &user.name).await {
                Ok(()) => no_store_json(TestForwardingResponse {
                    ok: true,
                    message: "Test message sent to your Discord webhook".to_string(),
                }),
                Err(e) => {
                    tracing::warn!(user_id = %user.id, target = "webhook", error = %e, "Forwarding test failed");
                    ApiError::resp(
                        StatusCode::BAD_GATEWAY,
                        "Forwarding test failed - see server logs",
                    )
                }
            }
        }
        "email" => {
            let Some(dest) = saved_email else {
                return ApiError::resp(
                    StatusCode::BAD_REQUEST,
                    "Save a forwarding email address first before testing",
                );
            };
            if !state.forwarder.is_relay_configured() {
                return ApiError::resp(
                    StatusCode::BAD_REQUEST,
                    "SMTP relay is not configured (set SMTP_RELAY_HOST)",
                );
            }
            let stamped =
                match check_and_mark_test_cooldown(&state.test_cooldowns, &user.id, "email") {
                    Ok(t) => t,
                    Err(resp) => return *resp,
                };
            let now_secs = Store::now_secs();
            let st_res = state.store.clone();
            let uid_res = user.id.clone();
            let reserved =
                match run_blocking(move || st_res.reserve_relay_quota(&uid_res, now_secs)).await {
                    Ok(opt) => opt,
                    Err(resp) => {
                        clear_test_cooldown_if_matches(
                            &state.test_cooldowns,
                            &user.id,
                            "email",
                            stamped,
                        );
                        return *resp;
                    }
                };
            let Some(day_key) = reserved else {
                clear_test_cooldown_if_matches(&state.test_cooldowns, &user.id, "email", stamped);
                return ApiError::resp(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Daily outbound email relay quota reached",
                );
            };
            let guard = QuotaGuard::new(state.store.clone(), user.id.clone(), day_key);
            match state.forwarder.send_test_email(&dest, &user.name).await {
                Ok(()) => {
                    guard.disarm();
                    no_store_json(TestForwardingResponse {
                        ok: true,
                        message: format!("Test email sent to {dest}"),
                    })
                }
                Err(e) => {
                    tracing::warn!(user_id = %user.id, target = "email", error = %e, "Forwarding test failed");
                    guard.refund_now().await;
                    shorten_test_cooldown_on_failure(
                        &state.test_cooldowns,
                        &user.id,
                        "email",
                        stamped,
                    );
                    ApiError::resp(
                        StatusCode::BAD_GATEWAY,
                        "Forwarding test failed - see server logs",
                    )
                }
            }
        }
        _ => unreachable!(),
    }
}

fn check_and_mark_test_cooldown(
    cooldowns: &Arc<Mutex<HashMap<String, Instant>>>,
    user_id: &str,
    target: &str,
) -> Result<Instant, Box<Response>> {
    let mut map = cooldowns.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    map.retain(|_, exp| *exp > now);
    let key = format!("{user_id}:{target}");
    if let Some(exp) = map.get(&key)
        && *exp > now
    {
        let wait = exp.duration_since(now).as_secs().max(1);
        return Err(Box::new(ApiError::resp(
            StatusCode::TOO_MANY_REQUESTS,
            format!("Please wait {wait}s before sending another test"),
        )));
    }
    let stamped_exp = now + TEST_COOLDOWN;
    map.insert(key, stamped_exp);
    Ok(stamped_exp)
}

fn clear_test_cooldown_if_matches(
    cooldowns: &Arc<Mutex<HashMap<String, Instant>>>,
    user_id: &str,
    target: &str,
    stamped: Instant,
) {
    let mut map = cooldowns.lock().unwrap_or_else(|e| e.into_inner());
    let key = format!("{user_id}:{target}");
    if map.get(&key) == Some(&stamped) {
        map.remove(&key);
    }
}

fn shorten_test_cooldown_on_failure(
    cooldowns: &Arc<Mutex<HashMap<String, Instant>>>,
    user_id: &str,
    target: &str,
    stamped: Instant,
) {
    let mut map = cooldowns.lock().unwrap_or_else(|e| e.into_inner());
    let key = format!("{user_id}:{target}");
    if map.get(&key) == Some(&stamped) {
        map.insert(key, Instant::now() + TEST_FAILURE_COOLDOWN);
    }
}

// ---- SSE ----

#[derive(Deserialize)]
struct EventsQuery {
    address: Option<String>,
}

struct MpscStream(mpsc::Receiver<Result<Event, Infallible>>);

impl Stream for MpscStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[derive(Serialize)]
struct SseMailPayload<'a> {
    local_part: &'a str,
}

async fn sse_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };

    {
        let mut counts = state.sse_counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(user.id.clone()).or_insert(0);
        if *entry >= state.config.max_sse_per_user {
            return ApiError::resp(StatusCode::TOO_MANY_REQUESTS, "Too many open live streams");
        }
        *entry += 1;
    }
    let guard = SseGuard {
        counts: state.sse_counts.clone(),
        user_id: user.id.clone(),
    };

    let watched_lp = query
        .address
        .as_deref()
        .and_then(|a| Store::normalize_local_part(a, &state.config.mail_domain).ok());

    let mut rx = state.events_tx.subscribe();
    let (tx, stream_rx) = mpsc::channel::<Result<Event, Infallible>>(32);
    let user_id = user.id;

    tokio::spawn(async move {
        let _guard = guard;
        let ready = Event::default()
            .event("ready")
            .retry(Duration::from_millis(1500))
            .data("ok");
        if tx.send(Ok(ready)).await.is_err() {
            return;
        }

        let deadline = tokio::time::sleep(SSE_LIFETIME);
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => {
                    break;
                }
                _ = tx.closed() => {
                    break;
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            let visible = match ev.owner_id.as_deref() {
                                Some(owner) => owner == user_id,
                                None => watched_lp.as_deref() == Some(ev.local_part.as_str()),
                            };
                            if !visible {
                                continue;
                            }
                            let ev_name = match ev.kind {
                                MailEventKind::Mail => "mail",
                                MailEventKind::Forwarded => "forwarded",
                            };
                            if let Ok(sse_ev) = Event::default()
                                .event(ev_name)
                                .json_data(SseMailPayload { local_part: &ev.local_part })
                                && tx.send(Ok(sse_ev)).await.is_err() {
                                    break;
                                }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let sync_ev = Event::default().event("sync").data("1");
                            if tx.send(Ok(sync_ev)).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let sse = Sse::new(MpscStream(stream_rx))
        .keep_alive(KeepAlive::new().interval(SSE_KEEPALIVE).text("ping"));

    let mut resp = sse.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

// ---- Addresses ----

struct AddressesResponse {
    permanent: Vec<AddressView>,
    locked: Vec<AddressView>,
}

// Serialize the same array under both keys (compatibility alias) without
// deep-cloning it.
impl Serialize for AddressesResponse {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("permanent", &self.permanent)?;
        map.serialize_entry("locked", &self.locked)?;
        map.serialize_entry("addresses", &self.locked)?;
        map.end()
    }
}

async fn list_addresses(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let store = state.store.clone();
    match run_blocking(move || store.list_user_addresses(&user.id, Store::now_secs())).await {
        Ok((permanent, locked)) => no_store_json(AddressesResponse { permanent, locked }),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct CreatePermanentRequest {
    local_part: Option<String>,
    #[serde(default = "default_format")]
    format: String,
}

async fn create_permanent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreatePermanentRequest>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    match run_blocking(move || {
        store.create_permanent_address(
            &user.id,
            &user.name,
            body.local_part.as_deref(),
            &body.format,
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(addr) => no_store_json(addr),
        Err(resp) => *resp,
    }
}

async fn promote_address(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local_part): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    match run_blocking(move || {
        store.promote_to_permanent(&user.id, &user.name, &local_part, Store::now_secs())
    })
    .await
    {
        Ok(addr) => no_store_json(addr),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct UpdateForwardingRequest {
    #[serde(default)]
    forward_email_enabled: bool,
    #[serde(default)]
    forward_webhook_enabled: bool,
    forward_keep_copy: Option<bool>,
    forward_email_override: Option<String>,
    #[serde(default)]
    clear_email_override: bool,
    forward_webhook_override: Option<String>,
    #[serde(default)]
    clear_webhook_override: bool,
}

async fn update_address_forwarding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local_part): Path<String>,
    Json(body): Json<UpdateForwardingRequest>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let patch = ForwardingPatch {
        forward_email_enabled: body.forward_email_enabled,
        forward_webhook_enabled: body.forward_webhook_enabled,
        forward_keep_copy: body.forward_keep_copy,
        forward_email_override: body.forward_email_override,
        clear_email_override: body.clear_email_override,
        forward_webhook_override: body.forward_webhook_override,
        clear_webhook_override: body.clear_webhook_override,
    };
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.update_address_forwarding(
            &user.id,
            &local_part,
            patch,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(addr) => no_store_json(addr),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct GenerateRequest {
    #[serde(default = "default_format")]
    format: String,
    #[serde(default)]
    lock: bool,
    #[serde(default)]
    password: Option<String>,
}

fn default_format() -> String {
    "uuid".to_string()
}

async fn generate_address(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GenerateRequest>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let needs_permit =
        body.lock && (state.config.auth.mode == AuthMode::None || body.password.is_some());
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.generate_address(
            &user.id,
            &user.name,
            &body.format,
            body.lock,
            body.password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(addr) => no_store_json(addr),
        Err(resp) => *resp,
    }
}

#[derive(Serialize)]
struct InboxResponse {
    address: AddressView,
    messages: Vec<MessageSummary>,
}

async fn get_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local_part): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.get_inbox_with_password(
            &user.id,
            &local_part,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok((address, messages)) => no_store_json(InboxResponse { address, messages }),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize, Default)]
struct LockRequest {
    #[serde(default)]
    password: Option<String>,
}

async fn lock_address(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local_part): Path<String>,
    body: Option<Json<LockRequest>>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let password = body
        .and_then(|Json(b)| b.password)
        .or_else(|| inbox_password(&headers));
    let store = state.store.clone();
    let needs_permit = state.config.auth.mode == AuthMode::None || password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.lock_address(
            &user.id,
            &user.name,
            &local_part,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(addr) => no_store_json(addr),
        Err(resp) => *resp,
    }
}

async fn extend_lock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local_part): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.extend_lock(
            &user.id,
            &local_part,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(addr) => no_store_json(addr),
        Err(resp) => *resp,
    }
}

async fn delete_address(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local_part): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.delete_address(
            &user.id,
            &local_part,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(resp) => *resp,
    }
}

// ---- Messages ----

async fn read_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.read_message(&user.id, &msg_id, password.as_deref(), Store::now_secs())
    })
    .await
    {
        Ok(detail) => no_store_json::<MessageDetail>(detail),
        Err(resp) => *resp,
    }
}

#[derive(Serialize)]
struct ExtendMessageResponse {
    id: String,
    expires_at: i64,
}

async fn extend_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let id_clone = msg_id.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.extend_message(&user.id, &id_clone, password.as_deref(), Store::now_secs())
    })
    .await
    {
        Ok(expires_at) => no_store_json(ExtendMessageResponse {
            id: msg_id,
            expires_at,
        }),
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct HtmlQuery {
    #[serde(default)]
    remote: u8,
}

#[derive(Serialize)]
struct HtmlResponse {
    html_srcdoc: String,
}

async fn get_message_html(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
    Query(query): Query<HtmlQuery>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let allow_remote = query.remote == 1;
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.get_html_srcdoc(
            &user.id,
            &msg_id,
            allow_remote,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(html_srcdoc) => no_store_json(HtmlResponse { html_srcdoc }),
        Err(resp) => *resp,
    }
}

async fn delete_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    if let Err(r) = verify_csrf(&headers, &state.config) {
        return *r;
    }
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.delete_message(&user.id, &msg_id, password.as_deref(), Store::now_secs())
    })
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(resp) => *resp,
    }
}

async fn download_raw(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(msg_id): Path<String>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let accept_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
    let store = state.store.clone();
    let msg_id_clone = msg_id.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.get_raw_message_encoded(
            &user.id,
            &msg_id_clone,
            accept_gzip,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(blob) => {
            let safe_id = sanitize_filename(&msg_id);
            let (bytes, is_gzip) = match blob {
                RawBlob::Gzip(b) => (b, true),
                RawBlob::Plain(b) => (b, false),
            };
            let mut resp = (StatusCode::OK, bytes).into_response();
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            if is_gzip {
                h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
            h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            if let Ok(cd) =
                HeaderValue::from_str(&format!("attachment; filename=\"{safe_id}.eml\""))
            {
                h.insert(header::CONTENT_DISPOSITION, cd);
            }
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            );
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            resp
        }
        Err(resp) => *resp,
    }
}

async fn download_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((msg_id, idx)): Path<(String, usize)>,
) -> Response {
    let user = match extract_user(&headers, &state.config) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let store = state.store.clone();
    let password = inbox_password(&headers);
    let needs_permit = password.is_some();
    match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
        store.get_attachment(
            &user.id,
            &msg_id,
            idx,
            password.as_deref(),
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(att) => {
            let safe_name = sanitize_filename(&att.filename);
            let ascii_fallback: String = safe_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let encoded = percent_encoding::utf8_percent_encode(
                &safe_name,
                percent_encoding::NON_ALPHANUMERIC,
            );
            let mut resp = (StatusCode::OK, att.bytes).into_response();
            let h = resp.headers_mut();
            let ct = HeaderValue::from_str(&att.content_type)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
            h.insert(header::CONTENT_TYPE, ct);
            if let Ok(cd) = HeaderValue::from_str(&format!(
                "attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"
            )) {
                h.insert(header::CONTENT_DISPOSITION, cd);
            }
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            );
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            resp
        }
        Err(resp) => *resp,
    }
}

fn no_store_json<T: Serialize>(value: T) -> Response {
    let mut resp = Json(value).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}
