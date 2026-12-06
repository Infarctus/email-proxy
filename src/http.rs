use std::collections::HashMap;
use std::convert::Infallible;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_core::Stream;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc};

use crate::config::{AuthMode, Config, is_valid_user_id};
use crate::forward::{Forwarder, html_escape};
use crate::metrics::Metrics;
use crate::mime::sanitize_filename;
use crate::store::{
    AddressView, ForwardingPatch, MessageDetail, MessageSummary, QuotaGuard, RawBlob, Store,
    StoreError, UserSettingsView, VerifyDecisionOutcome, VerifyPrep,
};

const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const APP_CSS: &str = include_str!("../static/app.css");
const SSE_LIFETIME: Duration = Duration::from_secs(85);
const SSE_KEEPALIVE: Duration = Duration::from_secs(25);
const TEST_COOLDOWN: Duration = Duration::from_secs(60);
const TEST_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
pub(crate) const DASHBOARD_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
pub(crate) const VERIFY_PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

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
    pub metrics: Metrics,
    pub sse_counts: Arc<Mutex<HashMap<String, usize>>>,
    pub test_cooldowns: Arc<Mutex<HashMap<String, Instant>>>,
    pub password_sem: Arc<Semaphore>,
    pub render_byte_budget: Arc<Semaphore>,
    pub render_budget_kib: u32,
}

impl AppState {
    #[cfg(test)]
    pub fn new(
        config: Arc<Config>,
        store: Store,
        forwarder: Forwarder,
        events_tx: broadcast::Sender<MailEvent>,
        smtp_alive: Arc<AtomicBool>,
    ) -> Self {
        Self::with_metrics(
            config,
            store,
            forwarder,
            events_tx,
            smtp_alive,
            Metrics::new(),
        )
    }

    pub fn with_metrics(
        config: Arc<Config>,
        store: Store,
        forwarder: Forwarder,
        events_tx: broadcast::Sender<MailEvent>,
        smtp_alive: Arc<AtomicBool>,
        metrics: Metrics,
    ) -> Self {
        let password_sem = Arc::new(Semaphore::new(config.max_password_concurrency));
        let render_budget_kib = ((config.max_http_render_inflight_bytes / 1024).max(1024))
            .min(u32::MAX as usize) as u32;
        let render_byte_budget = Arc::new(Semaphore::new(render_budget_kib as usize));
        Self {
            config,
            store,
            forwarder,
            events_tx,
            smtp_alive,
            metrics,
            sse_counts: Arc::new(Mutex::new(HashMap::new())),
            test_cooldowns: Arc::new(Mutex::new(HashMap::new())),
            password_sem,
            render_byte_budget,
            render_budget_kib,
        }
    }
}

struct SseGuard {
    counts: Arc<Mutex<HashMap<String, usize>>>,
    metrics: Metrics,
    user_id: String,
}

impl Drop for SseGuard {
    fn drop(&mut self) {
        self.metrics.sse_stream_closed();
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
struct AuthenticatedUser {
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
        StoreError::PasswordRateLimited(wait) => {
            let mut resp = ApiError::resp(StatusCode::TOO_MANY_REQUESTS, err.to_string());
            if let Ok(val) = HeaderValue::from_str(&wait.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            resp
        }
        StoreError::EmailNotVerified => ApiError::resp(StatusCode::BAD_REQUEST, err.to_string()),
        StoreError::VerifyCooldown(_) | StoreError::VerifyLimitReached => {
            ApiError::resp(StatusCode::TOO_MANY_REQUESTS, err.to_string())
        }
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

#[allow(deprecated)] // ring 0.17 still exposes the documented helper here.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(a, b).is_ok()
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

fn extract_user(headers: &HeaderMap, config: &Config) -> Result<AuthenticatedUser, Box<Response>> {
    let auth = &config.auth;

    if let Some(expected) = config.internal_auth_token.as_deref() {
        let matched = single_header_value(headers, &auth.internal_header)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()));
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
        return Ok(AuthenticatedUser {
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

    Ok(AuthenticatedUser { id, name })
}

/// CSRF guard for state-changing endpoints (POST / PUT / DELETE).
///
/// When `allow_null_origin` is false (default for authenticated API routes),
/// `Origin: null` is only accepted when `Sec-Fetch-Site: same-origin` proves
/// the request came from a same-origin document (browsers send `Origin: null`
/// on same-origin `<form method="POST">` submissions from pages with
/// `Referrer-Policy: no-referrer`). When `allow_null_origin` is true (public
/// capability-token forms like `/forward/verify`), `Origin: null` is also
/// permitted on browsers that omit `Sec-Fetch-Site`, while explicit cross-site
/// `Sec-Fetch-Site` or foreign `Origin` headers are still blocked.
fn verify_csrf_inner(
    headers: &HeaderMap,
    config: &Config,
    allow_null_origin: bool,
) -> Result<(), Box<Response>> {
    let sfs = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if let Some(sfs) = sfs
        && !matches!(sfs, "same-origin" | "none")
    {
        return Err(Box::new(ApiError::resp(
            StatusCode::FORBIDDEN,
            "Cross-site request blocked",
        )));
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        // Accept the Host-derived origin under both schemes only when the Host
        // header itself is explicitly allowlisted (loopback, PUBLIC_ORIGIN host,
        // or ALLOWED_HOSTS). This preserves loopback http deployments while
        // preventing DNS rebinding attacks.
        let host_matches = single_header_value(headers, "host")
            .and_then(|v| v.to_str().ok())
            .filter(|h| config.is_allowed_http_host(h))
            .is_some_and(|h| {
                origin.eq_ignore_ascii_case(&format!("https://{h}"))
                    || origin.eq_ignore_ascii_case(&format!("http://{h}"))
            });
        let null_allowed = origin == "null" && (allow_null_origin || sfs == Some("same-origin"));
        let allowed = origin == config.public_origin || host_matches || null_allowed;
        if !allowed {
            return Err(Box::new(ApiError::resp(
                StatusCode::FORBIDDEN,
                "Invalid request origin",
            )));
        }
    }
    Ok(())
}

fn verify_csrf(headers: &HeaderMap, config: &Config) -> Result<(), Box<Response>> {
    verify_csrf_inner(headers, config, false)
}

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        extract_user(&parts.headers, &state.config).map_err(|response| *response)
    }
}

/// An authenticated user whose state-changing request also passed the CSRF
/// checks. Axum runs the authentication part first, matching the historical
/// handler order.
#[derive(Debug, Clone)]
struct VerifiedUser(AuthenticatedUser);

impl Deref for VerifiedUser {
    type Target = AuthenticatedUser;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromRequestParts<AppState> for VerifiedUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user = AuthenticatedUser::from_request_parts(parts, state).await?;
        verify_csrf(&parts.headers, &state.config).map_err(|response| *response)?;
        Ok(Self(user))
    }
}

/// CSRF guard for public capability-token HTML forms (`POST /forward/verify`),
/// where `Referrer-Policy: no-referrer` causes browsers to send `Origin: null`.
struct CsrfChecked;

impl FromRequestParts<AppState> for CsrfChecked {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        verify_csrf_inner(&parts.headers, &state.config, true).map_err(|response| *response)?;
        Ok(Self)
    }
}

/// Optional password supplied through `X-Inbox-Password`.
struct InboxPassword(Option<String>);

impl FromRequestParts<AppState> for InboxPassword {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(inbox_password(&parts.headers)))
    }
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

const PASSWORD_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);
const RENDER_BUDGET_TIMEOUT: Duration = Duration::from_secs(10);

async fn acquire_render_permits(
    state: &AppState,
    msg_id: &str,
    multiplier: usize,
) -> Result<OwnedSemaphorePermit, Box<Response>> {
    let store = state.store.clone();
    let id = msg_id.to_string();
    let size_hint = tokio::task::spawn_blocking(move || store.message_raw_size_hint(&id))
        .await
        .ok()
        .flatten()
        .unwrap_or(64 * 1024);
    let estimated_kib = size_hint
        .saturating_mul(multiplier)
        .div_ceil(1024)
        .clamp(64, state.render_budget_kib as usize) as u32;
    match tokio::time::timeout(
        RENDER_BUDGET_TIMEOUT,
        state
            .render_byte_budget
            .clone()
            .acquire_many_owned(estimated_kib),
    )
    .await
    {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(Box::new(ApiError::resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal worker error",
        ))),
        Err(_) => Err(Box::new(ApiError::resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "Server busy rendering messages; please retry shortly",
        ))),
    }
}

/// Reject requests whose `Host` header (or HTTP/2 `:authority`) is not in the
/// configured allowlist (`PUBLIC_ORIGIN` host, loopback, or `ALLOWED_HOSTS`).
/// Defends against DNS rebinding on both read and write endpoints.
async fn enforce_allowed_host(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mut host_values = req.headers().get_all(header::HOST).iter();
    if let Some(first) = host_values.next() {
        if host_values.next().is_some() {
            return ApiError::resp(StatusCode::BAD_REQUEST, "Duplicate Host header");
        }
        let allowed = first
            .to_str()
            .ok()
            .is_some_and(|h| state.config.is_allowed_http_host(h));
        if !allowed {
            return ApiError::resp(StatusCode::MISDIRECTED_REQUEST, "Host not allowed");
        }
    } else if let Some(authority) = req.uri().authority()
        && !state.config.is_allowed_http_host(authority.as_str())
    {
        return ApiError::resp(StatusCode::MISDIRECTED_REQUEST, "Host not allowed");
    }
    next.run(req).await
}

/// Parse RFC 9110 `Accept-Encoding` quality values so `gzip;q=0` is honored
/// as an explicit rejection rather than matched by substring.
pub(crate) fn accepts_gzip(header_val: &str) -> bool {
    let mut explicit_gzip: Option<f32> = None;
    let mut wildcard_q: Option<f32> = None;

    for raw_item in header_val.split(',') {
        let mut parts = raw_item.split(';');
        let Some(coding) = parts.next().map(|s| s.trim().to_ascii_lowercase()) else {
            continue;
        };
        if coding.is_empty() {
            continue;
        }
        let mut q = 1.0_f32;
        let mut valid = true;
        for param in parts {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            if let Some((k, v)) = param.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
            {
                match v.trim().parse::<f32>() {
                    Ok(parsed) if (0.0..=1.0).contains(&parsed) => q = parsed,
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
        }
        if !valid {
            continue;
        }
        if coding == "gzip" || coding == "x-gzip" {
            explicit_gzip = Some(explicit_gzip.map_or(q, |prev| prev.max(q)));
        } else if coding == "*" {
            wildcard_q = Some(wildcard_q.map_or(q, |prev| prev.max(q)));
        }
    }

    match explicit_gzip {
        Some(q) => q > 0.0,
        None => wildcard_q.is_some_and(|q| q > 0.0),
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
        match tokio::time::timeout(PASSWORD_ACQUIRE_TIMEOUT, sem.clone().acquire_owned()).await {
            Ok(Ok(p)) => Some(p),
            Ok(Err(_)) => {
                return Err(Box::new(ApiError::resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal worker error",
                )));
            }
            Err(_) => {
                return Err(Box::new(ApiError::resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Server busy verifying passwords; please retry shortly",
                )));
            }
        }
    } else {
        None
    };
    run_blocking(f).await
}

pub fn router(state: AppState) -> Router {
    let any_forwarding = state.config.any_forwarding_enabled();
    let email_forwarding = state.config.enable_email_forwarding;

    let mut r = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/app.css", get(app_css))
        .route("/api/me", get(get_me))
        .route("/api/events", get(sse_events))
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
        .route("/api/messages/{id}/read", post(read_message))
        .route("/api/messages/{id}/extend", post(extend_message))
        .route("/api/messages/{id}/html", get(get_message_html))
        .route("/api/messages/{id}/raw", get(download_raw))
        .route(
            "/api/messages/{id}/attachments/{idx}",
            get(download_attachment),
        )
        .route("/api/messages/{id}", delete(delete_message));

    if any_forwarding {
        r = r
            .route("/api/settings", get(get_settings).put(update_settings))
            .route("/api/settings/test", post(test_forwarding))
            .route(
                "/api/addresses/{local_part}/forwarding",
                put(update_address_forwarding),
            );
    }

    if email_forwarding {
        r = r
            .route(
                "/api/settings/verify-email",
                post(resend_email_verification),
            )
            .route(
                "/forward/verify",
                get(get_forward_verify).post(post_forward_verify),
            );
    }

    r.layer(middleware::from_fn_with_state(
        state.clone(),
        enforce_allowed_host,
    ))
    .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Response {
    if !state.smtp_alive.load(Ordering::Relaxed) {
        return (StatusCode::SERVICE_UNAVAILABLE, "smtp down").into_response();
    }
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.health_check()).await {
        Ok(Ok(())) => (StatusCode::OK, "ok").into_response(),
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "Health check failed: database error");
            (StatusCode::SERVICE_UNAVAILABLE, "db error").into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "Health check failed: database worker error");
            (StatusCode::SERVICE_UNAVAILABLE, "db error").into_response()
        }
    }
}

async fn metrics(State(state): State<AppState>, _user: AuthenticatedUser) -> Response {
    let store = state.store.clone();
    let totals = tokio::task::spawn_blocking(move || {
        store.health_check()?;
        store.storage_totals()
    })
    .await;
    let (storage_msgs, storage_bytes) = match totals {
        Ok(Ok(totals)) => totals,
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "Metrics scrape failed: database error");
            return (StatusCode::SERVICE_UNAVAILABLE, "db error").into_response();
        }
        Err(error) => {
            tracing::warn!(error = %error, "Metrics scrape failed: database worker error");
            return (StatusCode::SERVICE_UNAVAILABLE, "db error").into_response();
        }
    };
    let smtp_up = state.smtp_alive.load(Ordering::Relaxed);
    let body = state
        .metrics
        .render_prometheus(smtp_up, storage_msgs, storage_bytes);
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

async fn index(_user: AuthenticatedUser) -> Response {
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

async fn app_js(_user: AuthenticatedUser) -> Response {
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

async fn app_css(_user: AuthenticatedUser) -> Response {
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
    // Raw values so new clients can render arbitrary TTLs exactly; the
    // rounded hour/day fields above stay for older clients.
    unread_ttl_secs: i64,
    read_ttl_secs: i64,
    permanent_unread_ttl_secs: i64,
    permanent_read_ttl_secs: i64,
    lock_duration_secs: i64,
    max_lock_horizon_secs: i64,
    tombstone_ttl_secs: i64,
    email_forwarding_enabled: bool,
    discord_forwarding_enabled: bool,
    smtp_relay_configured: bool,
}

/// Keep legacy hour/day fields from showing zero for a positive sub-unit TTL.
/// Otherwise preserve the historical floor division.
fn legacy_ttl_units(value: i64, unit: i64) -> i64 {
    if value <= 0 { 0 } else { (value / unit).max(1) }
}

async fn get_me(State(state): State<AppState>, user: AuthenticatedUser) -> Response {
    no_store_json(MeResponse {
        id: user.id,
        name: user.name,
        domain: state.config.mail_domain.clone(),
        auth_mode: state.config.auth.mode.as_str().to_string(),
        unread_ttl_hours: legacy_ttl_units(state.config.unread_ttl_secs, 3600),
        read_ttl_hours: legacy_ttl_units(state.config.read_ttl_secs, 3600),
        permanent_unread_ttl_days: legacy_ttl_units(state.config.permanent_unread_ttl_secs, 86400),
        permanent_read_ttl_hours: legacy_ttl_units(state.config.permanent_read_ttl_secs, 3600),
        permanent_slots_max: if state.config.permanent_slots_enabled() {
            state.config.max_permanent_per_user
        } else {
            0
        },
        lock_days: legacy_ttl_units(state.config.lock_duration_secs, 86400),
        max_lock_days: legacy_ttl_units(state.config.max_lock_horizon_secs, 86400),
        unread_ttl_secs: state.config.unread_ttl_secs,
        read_ttl_secs: state.config.read_ttl_secs,
        permanent_unread_ttl_secs: state.config.permanent_unread_ttl_secs,
        permanent_read_ttl_secs: state.config.permanent_read_ttl_secs,
        lock_duration_secs: state.config.lock_duration_secs,
        max_lock_horizon_secs: state.config.max_lock_horizon_secs,
        tombstone_ttl_secs: state.config.tombstone_ttl_secs,
        email_forwarding_enabled: state.config.enable_email_forwarding,
        discord_forwarding_enabled: state.config.enable_discord_forwarding,
        smtp_relay_configured: state.forwarder.is_relay_configured(),
    })
}

// ---- User Forwarding Settings ----

async fn get_settings(State(state): State<AppState>, user: AuthenticatedUser) -> Response {
    if !state.config.any_forwarding_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let store = state.store.clone();
    match run_blocking(move || store.get_user_settings(&user.id, Store::now_secs())).await {
        Ok(view) => no_store_json::<UserSettingsView>(view),
        Err(resp) => *resp,
    }
}

enum VerifyDispatchOutcome {
    AlreadyVerified,
    Dispatched,
}

async fn dispatch_email_verification(
    state: &AppState,
    user_id: &str,
    email: &str,
) -> Result<VerifyDispatchOutcome, Box<Response>> {
    let store = state.store.clone();
    let uid = user_id.to_string();
    let email_owned = email.to_string();
    let prep = run_blocking(move || {
        store.prepare_email_verification(&uid, &email_owned, Store::now_secs())
    })
    .await?;

    match prep {
        VerifyPrep::AlreadyVerified => Ok(VerifyDispatchOutcome::AlreadyVerified),
        VerifyPrep::SuppressedRefused => {
            // Identical response and timing as SendToken: never leak refusal state.
            Ok(VerifyDispatchOutcome::Dispatched)
        }
        VerifyPrep::SendToken {
            token,
            token_hash,
            email_display,
            day_key,
        } => {
            let Some(permit) = state.forwarder.try_reserve_verify_slot() else {
                let st_rb = state.store.clone();
                let uid_rb = user_id.to_string();
                let _ = tokio::task::spawn_blocking(move || {
                    st_rb.rollback_verify_send(&uid_rb, &token_hash, day_key);
                })
                .await;
                return Err(Box::new(ApiError::resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Verification email queue is busy; please try again shortly",
                )));
            };

            let fwd = state.forwarder.clone();
            let st_rb = state.store.clone();
            let uid_bg = user_id.to_string();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = fwd.send_verification_email(&email_display, &token).await {
                    tracing::warn!(
                        user_id = %uid_bg,
                        error = %e,
                        "Background confirmation email send failed"
                    );
                    let _ = tokio::task::spawn_blocking(move || {
                        st_rb.rollback_verify_send(&uid_bg, &token_hash, day_key);
                    })
                    .await;
                }
            });
            Ok(VerifyDispatchOutcome::Dispatched)
        }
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
    user: VerifiedUser,
    Json(body): Json<UpdateSettingsRequest>,
) -> Response {
    if !state.config.any_forwarding_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.config.enable_email_forwarding
        && (body.default_forward_email.is_some() || body.clear_email)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.config.enable_discord_forwarding
        && (body.default_forward_webhook.is_some() || body.clear_webhook)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let store = state.store.clone();
    let uid = user.id.clone();
    let (view, email_needing_verification) = match run_blocking(move || {
        store.update_user_settings_tracking(
            &uid,
            body.default_forward_email,
            body.clear_email,
            body.default_forward_webhook,
            body.clear_webhook,
            Store::now_secs(),
        )
    })
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };

    if let Some(email) = email_needing_verification
        && state.forwarder.is_relay_configured()
        && let Err(_resp) = dispatch_email_verification(&state, &user.id, &email).await
    {
        tracing::warn!(
            user_id = %user.id,
            "Saved unverified default email; automatic confirmation dispatch deferred"
        );
    }

    no_store_json::<UserSettingsView>(view)
}

#[derive(Deserialize, Default)]
struct ResendVerificationRequest {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Serialize)]
struct ResendVerificationResponse {
    ok: bool,
    already_verified: bool,
    message: String,
}

async fn resend_email_verification(
    State(state): State<AppState>,
    user: VerifiedUser,
    body: Option<Json<ResendVerificationRequest>>,
) -> Response {
    if !state.config.enable_email_forwarding {
        return StatusCode::NOT_FOUND.into_response();
    }

    let requested = body
        .and_then(|Json(b)| b.email)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let target_email = match requested {
        Some(raw) => {
            let st = state.store.clone();
            let uid = user.id.clone();
            match run_blocking(move || st.is_user_configured_forward_email(&uid, &raw)).await {
                Ok(Some(configured)) => configured,
                Ok(None) => {
                    return ApiError::resp(
                        StatusCode::BAD_REQUEST,
                        "Save this forwarding email address first before requesting confirmation",
                    );
                }
                Err(resp) => return *resp,
            }
        }
        None => {
            let st = state.store.clone();
            let uid = user.id.clone();
            match run_blocking(move || st.get_user_settings_raw(&uid)).await {
                Ok((Some(saved), _)) => saved,
                Ok((None, _)) => {
                    return ApiError::resp(
                        StatusCode::BAD_REQUEST,
                        "Save a forwarding email address first before requesting confirmation",
                    );
                }
                Err(resp) => return *resp,
            }
        }
    };

    if !state.forwarder.is_relay_configured() {
        return ApiError::resp(
            StatusCode::BAD_REQUEST,
            "SMTP relay is not configured (set SMTP_RELAY_HOST)",
        );
    }

    match dispatch_email_verification(&state, &user.id, &target_email).await {
        Ok(VerifyDispatchOutcome::AlreadyVerified) => no_store_json(ResendVerificationResponse {
            ok: true,
            already_verified: true,
            message: "This forwarding email is already confirmed".to_string(),
        }),
        Ok(VerifyDispatchOutcome::Dispatched) => no_store_json(ResendVerificationResponse {
            ok: true,
            already_verified: false,
            message: format!("Confirmation email sent to {target_email}"),
        }),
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
    user: VerifiedUser,
    Json(body): Json<TestForwardingRequest>,
) -> Response {
    if !state.config.any_forwarding_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }

    if !matches!(body.target.as_str(), "webhook" | "email") {
        return ApiError::resp(
            StatusCode::BAD_REQUEST,
            "target must be 'webhook' or 'email'",
        );
    }

    if body.target == "email" && !state.config.enable_email_forwarding {
        return StatusCode::NOT_FOUND.into_response();
    }
    if body.target == "webhook" && !state.config.enable_discord_forwarding {
        return StatusCode::NOT_FOUND.into_response();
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
            let st_ver = state.store.clone();
            let uid_ver = user.id.clone();
            let dest_ver = dest.clone();
            let verified =
                match run_blocking(move || st_ver.is_email_verified_for_user(&uid_ver, &dest_ver))
                    .await
                {
                    Ok(v) => v,
                    Err(resp) => return *resp,
                };
            if !verified {
                return ApiError::resp(
                    StatusCode::BAD_REQUEST,
                    "Confirm your forwarding email address before sending a test email",
                );
            }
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
    user: AuthenticatedUser,
    Query(query): Query<EventsQuery>,
) -> Response {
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
        metrics: state.metrics.clone(),
        user_id: user.id.clone(),
    };
    state.metrics.sse_stream_opened();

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

async fn list_addresses(State(state): State<AppState>, user: AuthenticatedUser) -> Response {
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
    user: VerifiedUser,
    Json(body): Json<CreatePermanentRequest>,
) -> Response {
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
    user: VerifiedUser,
    Path(local_part): Path<String>,
) -> Response {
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
    forward_email_enabled: Option<bool>,
    #[serde(default)]
    forward_webhook_enabled: Option<bool>,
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
    user: VerifiedUser,
    Path(local_part): Path<String>,
    inbox: InboxPassword,
    Json(body): Json<UpdateForwardingRequest>,
) -> Response {
    if !state.config.any_forwarding_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.config.enable_email_forwarding
        && (body.forward_email_enabled.is_some()
            || body.forward_email_override.is_some()
            || body.clear_email_override)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.config.enable_discord_forwarding
        && (body.forward_webhook_enabled.is_some()
            || body.forward_webhook_override.is_some()
            || body.clear_webhook_override)
    {
        return StatusCode::NOT_FOUND.into_response();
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
    let password = inbox.0;
    let needs_permit = password.is_some();
    let uid = user.id.clone();
    let (addr, email_needing_verification) =
        match run_blocking_with_password_permit(&state.password_sem, needs_permit, move || {
            store.update_address_forwarding_tracking(
                &uid,
                &local_part,
                patch,
                password.as_deref(),
                Store::now_secs(),
            )
        })
        .await
        {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };

    if let Some(email) = email_needing_verification
        && state.forwarder.is_relay_configured()
        && let Err(_resp) = dispatch_email_verification(&state, &user.id, &email).await
    {
        tracing::warn!(
            user_id = %user.id,
            "Saved unverified email override; automatic confirmation dispatch deferred"
        );
    }

    no_store_json(addr)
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
    user: VerifiedUser,
    Json(body): Json<GenerateRequest>,
) -> Response {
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
    user: AuthenticatedUser,
    Path(local_part): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let store = state.store.clone();
    let password = inbox.0;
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
    user: VerifiedUser,
    Path(local_part): Path<String>,
    inbox: InboxPassword,
    body: Option<Json<LockRequest>>,
) -> Response {
    let password = body.and_then(|Json(b)| b.password).or(inbox.0);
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
    user: VerifiedUser,
    Path(local_part): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let store = state.store.clone();
    let password = inbox.0;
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
    user: VerifiedUser,
    Path(local_part): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let store = state.store.clone();
    let password = inbox.0;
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
    user: VerifiedUser,
    Path(msg_id): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let _render_permit = match acquire_render_permits(&state, &msg_id, 3).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let store = state.store.clone();
    let password = inbox.0;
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
    user: VerifiedUser,
    Path(msg_id): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let store = state.store.clone();
    let id_clone = msg_id.clone();
    let password = inbox.0;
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
    user: AuthenticatedUser,
    Path(msg_id): Path<String>,
    Query(query): Query<HtmlQuery>,
    inbox: InboxPassword,
) -> Response {
    let _render_permit = match acquire_render_permits(&state, &msg_id, 3).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let allow_remote = query.remote == 1;
    let store = state.store.clone();
    let password = inbox.0;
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
    user: VerifiedUser,
    Path(msg_id): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let store = state.store.clone();
    let password = inbox.0;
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
    user: AuthenticatedUser,
    Path(msg_id): Path<String>,
    inbox: InboxPassword,
) -> Response {
    let accept_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(accepts_gzip);
    let multiplier = if accept_gzip { 1 } else { 2 };
    let _render_permit = match acquire_render_permits(&state, &msg_id, multiplier).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let store = state.store.clone();
    let msg_id_clone = msg_id.clone();
    let password = inbox.0;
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
    user: AuthenticatedUser,
    Path((msg_id, idx)): Path<(String, usize)>,
    inbox: InboxPassword,
) -> Response {
    let _render_permit = match acquire_render_permits(&state, &msg_id, 2).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let store = state.store.clone();
    let password = inbox.0;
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

// ---- Public Email Forwarding Verification & Permanent Refusal ----

#[derive(Deserialize, Default)]
struct VerifyPageQuery {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct VerifySubmitForm {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    decision: Option<String>,
}

fn verify_html_response(status: StatusCode, title: &str, body_html: &str) -> Response {
    let esc_title = html_escape(title);
    let page = format!(
        "<!doctype html>\
         <html lang=\"en\">\
         <head>\
         <meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{esc_title} — Email Proxy</title>\
         <style>\
         :root{{color-scheme:dark;font:14px/1.55 system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}}\
         *{{box-sizing:border-box}}\
         body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at 75% 0%,rgba(35,38,63,.45),transparent 55%),#0c1018;color:#edf0f7}}\
         .card{{width:min(520px,100%);background:#141a26;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:26px 28px;box-shadow:0 18px 50px rgba(0,0,0,.45)}}\
         .brand{{font-size:11px;letter-spacing:1.5px;text-transform:uppercase;color:#919bad;font-weight:650;margin-bottom:10px}}\
         h1{{margin:0 0 12px;font-size:20px;line-height:1.3}}\
         p{{margin:0 0 14px;color:#cbd5e1}}\
         code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#0d1320;padding:2px 6px;border-radius:6px;border:1px solid rgba(255,255,255,.08);color:#edf0f7;word-break:break-all}}\
         .actions{{display:flex;flex-direction:column;gap:12px;margin-top:20px}}\
         form{{margin:0}}\
         button{{width:100%;padding:11px 16px;border-radius:9px;font:inherit;font-weight:600;cursor:pointer;border:1px solid transparent;transition:background .15s,border-color .15s}}\
         button.primary{{background:#7784e5;border-color:rgba(165,180,252,.35);color:#fff}}\
         button.primary:hover{{background:#8894ed}}\
         button.danger{{background:rgba(225,90,114,.16);border-color:rgba(225,90,114,.42);color:#fda4af}}\
         button.danger:hover{{background:rgba(225,90,114,.28)}}\
         .sub{{font-size:12px;color:#919bad;margin:6px 0 0}}\
         .divider{{height:1px;background:rgba(255,255,255,.08);margin:4px 0}}\
         .ok{{color:#6ee7b7}}\
         .err{{color:#fda4af}}\
         </style>\
         </head>\
         <body><!--email_off--><main class=\"card\"><div class=\"brand\">Email Proxy</div>{body_html}</main><!--/email_off--></body>\
         </html>"
    );
    let mut resp = (status, Html(page)).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(VERIFY_PAGE_CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn verify_invalid_page() -> Response {
    verify_html_response(
        StatusCode::BAD_REQUEST,
        "Invalid or expired link",
        "<h1 class=\"err\">Invalid or expired confirmation link</h1>\
         <p>This confirmation link is invalid, has already been used, or has expired.</p>\
         <p class=\"sub\">If you still want to enable email forwarding, request a new confirmation email from your Email Proxy settings.</p>",
    )
}

async fn get_forward_verify(
    State(state): State<AppState>,
    Query(query): Query<VerifyPageQuery>,
) -> Response {
    if !state.config.enable_email_forwarding {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(token) = query.token.filter(|t| !t.is_empty()) else {
        return verify_invalid_page();
    };
    let store = state.store.clone();
    let tok_lookup = token.clone();
    let info =
        match run_blocking(move || store.lookup_verification_token(&tok_lookup, Store::now_secs()))
            .await
        {
            Ok(Some(info)) => info,
            Ok(None) => return verify_invalid_page(),
            Err(resp) => return *resp,
        };

    let esc_email = html_escape(&info.email_display);
    let esc_domain = html_escape(&state.config.mail_domain);
    let esc_token = html_escape(&token);
    let refuse_first = query.action.as_deref() == Some("refuse");

    let confirm_block = format!(
        "<form method=\"POST\" action=\"/forward/verify\">\
           <input type=\"hidden\" name=\"token\" value=\"{esc_token}\">\
           <input type=\"hidden\" name=\"decision\" value=\"confirm\">\
           <button type=\"submit\" class=\"primary\">Confirm email forwarding</button>\
           <p class=\"sub\">Allow the requesting account on {esc_domain} to forward emails to <code>{esc_email}</code>.</p>\
         </form>"
    );
    let refuse_block = format!(
        "<form method=\"POST\" action=\"/forward/verify\">\
           <input type=\"hidden\" name=\"token\" value=\"{esc_token}\">\
           <input type=\"hidden\" name=\"decision\" value=\"refuse\">\
           <button type=\"submit\" class=\"danger\">Permanently refuse</button>\
           <p class=\"sub\">Permanently block all forwarding and confirmation emails to <code>{esc_email}</code> from {esc_domain} (this also stops any existing forwarding to this address).</p>\
         </form>"
    );

    let (heading, actions) = if refuse_first {
        (
            "Permanently refuse email forwarding?",
            format!("{refuse_block}<div class=\"divider\"></div>{confirm_block}"),
        )
    } else {
        (
            "Confirm email forwarding",
            format!("{confirm_block}<div class=\"divider\"></div>{refuse_block}"),
        )
    };

    let body = format!(
        "<h1>{heading}</h1>\
         <p>An account on <strong>{esc_domain}</strong> requested to forward incoming emails to <code>{esc_email}</code>.</p>\
         <div class=\"actions\">{actions}</div>"
    );

    verify_html_response(StatusCode::OK, heading, &body)
}

async fn post_forward_verify(
    State(state): State<AppState>,
    _csrf: CsrfChecked,
    form: Result<Form<VerifySubmitForm>, FormRejection>,
) -> Response {
    if !state.config.enable_email_forwarding {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(Form(body)) = form else {
        return verify_invalid_page();
    };
    let Some(token) = body.token.filter(|t| !t.is_empty()) else {
        return verify_invalid_page();
    };
    let decision = body.decision.as_deref().unwrap_or("");
    let store = state.store.clone();
    let outcome = match decision {
        "confirm" => {
            match run_blocking(move || store.confirm_verification_token(&token, Store::now_secs()))
                .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            }
        }
        "refuse" => {
            match run_blocking(move || store.refuse_verification_token(&token, Store::now_secs()))
                .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            }
        }
        _ => return verify_invalid_page(),
    };

    let esc_domain = html_escape(&state.config.mail_domain);
    match outcome {
        VerifyDecisionOutcome::Confirmed { email_display } => {
            let esc_email = html_escape(&email_display);
            verify_html_response(
                StatusCode::OK,
                "Forwarding confirmed",
                &format!(
                    "<h1 class=\"ok\">Email forwarding confirmed</h1>\
                     <p>Incoming emails can now be forwarded to <code>{esc_email}</code> for the requesting account on <strong>{esc_domain}</strong>.</p>\
                     <p class=\"sub\">You may safely close this tab.</p>"
                ),
            )
        }
        VerifyDecisionOutcome::Refused { email_display } => {
            let esc_email = html_escape(&email_display);
            verify_html_response(
                StatusCode::OK,
                "Forwarding permanently refused",
                &format!(
                    "<h1>Forwarding permanently refused</h1>\
                     <p><code>{esc_email}</code> has been permanently blocked from receiving forwarded or confirmation emails from <strong>{esc_domain}</strong>.</p>\
                     <p class=\"sub\">Any active forwarding to this address has been disabled. You may safely close this tab.</p>"
                ),
            )
        }
        VerifyDecisionOutcome::InvalidOrExpired => verify_invalid_page(),
    }
}
