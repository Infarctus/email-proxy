use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufReader, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader as TokioBufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::config::Config;
use crate::forward::Forwarder;
use crate::http::{MailEvent, MailEventKind};
use crate::mime;
use crate::store::{DeliveryPlan, Store, StoreError};

const MAX_CMD_LINE_BYTES: usize = 4096;
const MAX_DATA_LINE_BYTES: usize = 65536;
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DATA_READ_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_COMMANDS_PER_SESSION: usize = 100;
const DATA_FORWARD_DEADLINE: Duration = Duration::from_secs(25);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RcptDeliveryOutcome {
    Delivered,
    Discarded,
    StorageFull,
    TempFailure,
}

pub(crate) fn select_data_reply(outcomes: &[RcptDeliveryOutcome]) -> (&'static str, bool) {
    let mut delivered = 0usize;
    let mut storage_full = 0usize;
    let mut temp_failure = 0usize;
    for outcome in outcomes {
        match outcome {
            RcptDeliveryOutcome::Delivered => delivered += 1,
            RcptDeliveryOutcome::Discarded => {}
            RcptDeliveryOutcome::StorageFull => storage_full += 1,
            RcptDeliveryOutcome::TempFailure => temp_failure += 1,
        }
    }
    if storage_full == 0 && temp_failure == 0 {
        ("250 2.0.0 Ok: queued", false)
    } else if delivered > 0 {
        ("250 2.0.0 Ok: queued", true)
    } else if storage_full > 0 && temp_failure == 0 {
        ("452 4.3.1 Insufficient system storage", false)
    } else {
        ("451 4.3.0 Temporary local storage failure", false)
    }
}

pub type SharedTls = Arc<RwLock<Option<TlsAcceptor>>>;

pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, String> {
    let cert_file = File::open(cert_path)
        .map_err(|e| format!("failed to open TLS cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse TLS cert PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS cert file contains no certificates".to_string());
    }

    let key_file = File::open(key_path)
        .map_err(|e| format!("failed to open TLS key {}: {e}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("failed to parse TLS key PEM: {e}"))?
        .ok_or_else(|| "TLS key file contains no private key".to_string())?;

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS cert/key pair: {e}"))?;

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

#[derive(Default)]
struct RateTracker {
    active_conns: HashMap<IpAddr, usize>,
    msg_timestamps: HashMap<IpAddr, VecDeque<Instant>>,
}

impl RateTracker {
    fn try_acquire_conn(&mut self, ip: IpAddr, max: usize) -> bool {
        let count = self.active_conns.entry(ip).or_insert(0);
        if *count >= max {
            return false;
        }
        *count += 1;
        true
    }

    fn release_conn(&mut self, ip: IpAddr) {
        if let Some(count) = self.active_conns.get_mut(&ip) {
            if *count <= 1 {
                self.active_conns.remove(&ip);
            } else {
                *count -= 1;
            }
        }
    }

    fn check_msg_rate(&mut self, ip: IpAddr, max_per_min: usize) -> bool {
        if max_per_min == 0 {
            return false;
        }
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        if let Some(q) = self.msg_timestamps.get_mut(&ip) {
            while q.front().is_some_and(|t| *t < cutoff) {
                q.pop_front();
            }
            let allowed = q.len() < max_per_min;
            if q.is_empty() {
                self.msg_timestamps.remove(&ip);
            }
            allowed
        } else {
            true
        }
    }

    fn record_msg(&mut self, ip: IpAddr) {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let q = self.msg_timestamps.entry(ip).or_default();
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        q.push_back(now);
        if self.msg_timestamps.len() > 2048 {
            self.msg_timestamps.retain(|_, v| {
                while v.front().is_some_and(|t| *t < cutoff) {
                    v.pop_front();
                }
                !v.is_empty()
            });
        }
    }
}

struct ConnGuard {
    tracker: Arc<Mutex<RateTracker>>,
    ip: IpAddr,
    _global_permit: OwnedSemaphorePermit,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release_conn(self.ip);
    }
}

enum SmtpStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SmtpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            SmtpStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            SmtpStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SmtpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            SmtpStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            SmtpStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            SmtpStream::Plain(s) => Pin::new(s).poll_flush(cx),
            SmtpStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            SmtpStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            SmtpStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub async fn serve(
    listener: TcpListener,
    config: Arc<Config>,
    store: Store,
    tls: SharedTls,
    events_tx: broadcast::Sender<MailEvent>,
    forwarder: Forwarder,
) -> std::io::Result<()> {
    let tracker = Arc::new(Mutex::new(RateTracker::default()));
    let global_conns = Arc::new(Semaphore::new(config.max_smtp_conns_global));
    let data_byte_budget = Arc::new(Semaphore::new(
        (config.max_smtp_inflight_bytes / 1024).max(1024),
    ));

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::Interrupted
                        | ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "Transient SMTP accept error; backing off 100ms");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let Ok(global_permit) = global_conns.clone().try_acquire_owned() else {
            // Non-blocking best-effort 421: never await I/O in the accept loop
            // so a slow-reading peer during a flood cannot stall other senders.
            let _ = stream.try_write(b"421 4.7.0 Server busy, too many concurrent connections\r\n");
            drop(stream);
            continue;
        };

        let ip = peer.ip();
        let allowed = tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_acquire_conn(ip, config.max_conns_per_ip);
        if !allowed {
            drop(global_permit);
            let _ = stream.try_write(b"421 4.7.0 Too many concurrent connections from your IP\r\n");
            drop(stream);
            continue;
        }

        let guard = ConnGuard {
            tracker: tracker.clone(),
            ip,
            _global_permit: global_permit,
        };
        let cfg = config.clone();
        let st = store.clone();
        let tls_ref = tls.clone();
        let trk = tracker.clone();
        let ev = events_tx.clone();
        let fwd = forwarder.clone();
        let data_budget = data_byte_budget.clone();

        tokio::spawn(async move {
            let _guard = guard;
            handle_connection(stream, peer, cfg, st, tls_ref, trk, ev, fwd, data_budget).await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    config: Arc<Config>,
    store: Store,
    tls: SharedTls,
    tracker: Arc<Mutex<RateTracker>>,
    events_tx: broadcast::Sender<MailEvent>,
    forwarder: Forwarder,
    data_byte_budget: Arc<Semaphore>,
) {
    let mut reader = TokioBufReader::new(SmtpStream::Plain(stream));
    let mut is_tls = false;
    let mut greeted = false;
    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<(String, String)> = Vec::new();
    let mut rcpt_seen: HashSet<String> = HashSet::new();

    if write_line(
        reader.get_mut(),
        &format!("220 {} ESMTP Ready", config.smtp_hostname),
    )
    .await
    .is_err()
    {
        return;
    }

    let mut line_buf = Vec::with_capacity(512);
    let mut cmd_count: usize = 0;

    loop {
        line_buf.clear();
        match read_bounded_line(&mut reader, &mut line_buf, MAX_CMD_LINE_BYTES).await {
            Ok(ReadLineStatus::Ok) => {}
            Ok(ReadLineStatus::Eof) => return,
            Ok(ReadLineStatus::TooLong) => {
                let _ = write_line(reader.get_mut(), "500 5.5.2 Line too long").await;
                return;
            }
            Err(_) => return,
        }

        cmd_count += 1;
        if cmd_count > MAX_COMMANDS_PER_SESSION {
            let _ = write_line(
                reader.get_mut(),
                "421 4.4.5 Too many commands, try again later",
            )
            .await;
            return;
        }

        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            if write_line(reader.get_mut(), "500 5.5.2 Empty command")
                .await
                .is_err()
            {
                return;
            }
            continue;
        }

        let (verb_raw, arg_raw) = match trimmed.split_once(' ') {
            Some((v, a)) => (v, a.trim()),
            None => (trimmed, ""),
        };
        let verb = verb_raw.to_ascii_uppercase();

        match verb.as_str() {
            "EHLO" => {
                if arg_raw.is_empty() {
                    let _ = write_line(reader.get_mut(), "501 5.5.4 Syntax: EHLO hostname").await;
                    continue;
                }
                greeted = true;
                mail_from = None;
                rcpt_to.clear();
                rcpt_seen.clear();

                let has_tls = !is_tls && tls.read().unwrap().is_some();
                let mut lines = vec![
                    format!("250-{}", config.smtp_hostname),
                    format!("250-SIZE {}", config.max_message_bytes),
                    "250-8BITMIME".to_string(),
                ];
                if has_tls {
                    lines.push("250-STARTTLS".to_string());
                }
                lines.push("250 PIPELINING".to_string());
                let resp = lines.join("\r\n");
                if write_line(reader.get_mut(), &resp).await.is_err() {
                    return;
                }
            }
            "HELO" => {
                if arg_raw.is_empty() {
                    let _ = write_line(reader.get_mut(), "501 5.5.4 Syntax: HELO hostname").await;
                    continue;
                }
                greeted = true;
                mail_from = None;
                rcpt_to.clear();
                rcpt_seen.clear();
                if write_line(reader.get_mut(), &format!("250 {}", config.smtp_hostname))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            "STARTTLS" => {
                if is_tls {
                    let _ = write_line(reader.get_mut(), "503 5.5.1 TLS already active").await;
                    continue;
                }
                if !reader.buffer().is_empty() {
                    let _ = write_line(
                        reader.get_mut(),
                        "501 5.5.4 Pipelining not allowed before STARTTLS",
                    )
                    .await;
                    return;
                }
                let acceptor = tls.read().unwrap().clone();
                let Some(acceptor) = acceptor else {
                    let _ = write_line(reader.get_mut(), "454 4.7.0 TLS not available").await;
                    continue;
                };
                if write_line(reader.get_mut(), "220 2.0.0 Ready to start TLS")
                    .await
                    .is_err()
                {
                    return;
                }
                let plain = match reader.into_inner() {
                    SmtpStream::Plain(s) => s,
                    SmtpStream::Tls(_) => return,
                };
                match timeout(Duration::from_secs(20), acceptor.accept(plain)).await {
                    Ok(Ok(tls_stream)) => {
                        reader = TokioBufReader::new(SmtpStream::Tls(Box::new(tls_stream)));
                        is_tls = true;
                        greeted = false;
                        mail_from = None;
                        rcpt_to.clear();
                        rcpt_seen.clear();
                    }
                    _ => return,
                }
            }
            "MAIL" => {
                if !greeted {
                    let _ = write_line(reader.get_mut(), "503 5.5.1 Send EHLO/HELO first").await;
                    continue;
                }
                if mail_from.is_some() {
                    let _ =
                        write_line(reader.get_mut(), "503 5.5.1 Sender already specified").await;
                    continue;
                }
                let Some(addr) = parse_envelope_addr(arg_raw, "FROM:") else {
                    let _ =
                        write_line(reader.get_mut(), "501 5.1.7 Syntax: MAIL FROM:<address>").await;
                    continue;
                };
                if let Some(declared_size) = parse_size_param(arg_raw)
                    && declared_size > config.max_message_bytes
                {
                    let _ = write_line(
                        reader.get_mut(),
                        "552 5.3.4 Message size exceeds fixed maximum",
                    )
                    .await;
                    continue;
                }
                mail_from = Some(addr);
                rcpt_to.clear();
                rcpt_seen.clear();
                let _ = write_line(reader.get_mut(), "250 2.1.0 Ok").await;
            }
            "RCPT" => {
                if mail_from.is_none() {
                    let _ = write_line(reader.get_mut(), "503 5.5.1 Need MAIL command first").await;
                    continue;
                }
                let Some(raw_addr) = parse_envelope_addr(arg_raw, "TO:") else {
                    let _ =
                        write_line(reader.get_mut(), "501 5.1.3 Syntax: RCPT TO:<address>").await;
                    continue;
                };
                if rcpt_to.len() >= config.max_recipients {
                    let _ = write_line(reader.get_mut(), "452 4.5.3 Too many recipients").await;
                    continue;
                }
                let Some((lp_raw, domain_raw)) = raw_addr.rsplit_once('@') else {
                    let _ =
                        write_line(reader.get_mut(), "550 5.1.1 Invalid recipient address").await;
                    continue;
                };
                if !domain_raw.eq_ignore_ascii_case(&config.mail_domain) {
                    let _ = write_line(reader.get_mut(), "550 5.7.1 Relaying denied").await;
                    continue;
                }
                match Store::normalize_local_part(lp_raw, &config.mail_domain) {
                    Ok(normalized) => {
                        if rcpt_seen.insert(normalized.clone()) {
                            rcpt_to.push((normalized, raw_addr));
                        }
                        let _ = write_line(reader.get_mut(), "250 2.1.5 Ok").await;
                    }
                    Err(_) => {
                        let _ =
                            write_line(reader.get_mut(), "550 5.1.1 Invalid recipient local part")
                                .await;
                    }
                }
            }
            "DATA" => {
                if mail_from.is_none() || rcpt_to.is_empty() {
                    let _ = write_line(
                        reader.get_mut(),
                        "503 5.5.1 Need MAIL and RCPT commands first",
                    )
                    .await;
                    continue;
                }

                let within_rate = tracker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_msg_rate(peer.ip(), config.max_msgs_per_ip_per_min);
                if !within_rate {
                    let _ = write_line(
                        reader.get_mut(),
                        "421 4.7.0 Rate limit exceeded, try again later",
                    )
                    .await;
                    return;
                }

                if write_line(reader.get_mut(), "354 End data with <CR><LF>.<CR><LF>")
                    .await
                    .is_err()
                {
                    return;
                }

                match timeout(
                    DATA_READ_TIMEOUT,
                    read_smtp_data(&mut reader, config.max_message_bytes, &data_byte_budget),
                )
                .await
                {
                    Ok(Ok(DataReadResult::Ok(raw_bytes, _data_permits))) => {
                        tracker
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_msg(peer.ip());
                        let from_str = mail_from.take().unwrap_or_default();
                        let recipients = std::mem::take(&mut rcpt_to);
                        rcpt_seen.clear();
                        let now = Store::now_secs();
                        let raw_arc = Arc::new(raw_bytes);
                        let peer_ip = peer.ip();
                        let byte_len = raw_arc.len();

                        // Step 1: Parse MIME summary ONCE + snapshot routing plans (no mutex held across I/O!)
                        // Deduplicate routed targets so e.g. `foo+a` and `foo+b` deliver once to `foo`.
                        let st_plan = store.clone();
                        let raw_for_plan = raw_arc.clone();
                        let from_for_plan = from_str.clone();
                        let plan_res = tokio::task::spawn_blocking(move || {
                            let fallback_to = recipients
                                .first()
                                .map(|(_, raw_rcpt)| raw_rcpt.as_str())
                                .unwrap_or("");
                            let summary =
                                mime::parse_summary(&raw_for_plan, &from_for_plan, fallback_to);

                            let mut seen_routed: HashSet<String> = HashSet::new();
                            let mut planned: Vec<(String, DeliveryPlan)> =
                                Vec::with_capacity(recipients.len());
                            for (lp, raw_rcpt) in recipients {
                                match st_plan.resolve_delivery_plan(&lp, now) {
                                    Ok(plan) => match &plan {
                                        DeliveryPlan::Blackhole => {
                                            planned.push((raw_rcpt, plan));
                                        }
                                        DeliveryPlan::Deliver {
                                            routed_local_part, ..
                                        } => {
                                            if seen_routed.insert(routed_local_part.clone()) {
                                                planned.push((raw_rcpt, plan));
                                            }
                                        }
                                    },
                                    Err(e) => {
                                        tracing::error!(
                                            peer = %peer_ip,
                                            local_part = %lp,
                                            error = %e,
                                            "Failed to resolve delivery plan"
                                        );
                                        return Err(e);
                                    }
                                }
                            }
                            Ok((summary, planned))
                        })
                        .await;

                        let reply = match plan_res {
                            Ok(Ok((summary, planned))) => {
                                let summary = Arc::new(summary);
                                let deadline = Instant::now() + DATA_FORWARD_DEADLINE;
                                let mut outcomes: Vec<RcptDeliveryOutcome> = Vec::new();
                                let mut no_store_tasks: JoinSet<RcptDeliveryOutcome> =
                                    JoinSet::new();
                                let mut store_plans: Vec<(String, DeliveryPlan)> = Vec::new();

                                // Password-locked addresses carry no owner; attribute their
                                // forwarding rate limit and relay quota to the single anonymous
                                // identity instead of an empty user id.
                                let fallback_owner = config.auth.anonymous_user_id.clone();

                                for (raw_rcpt, plan) in planned {
                                    match plan {
                                        DeliveryPlan::Blackhole => {
                                            tracing::info!(
                                                peer = %peer_ip,
                                                rcpt = %raw_rcpt,
                                                "Blackholed inbound mail (relay bounce or tombstoned address)"
                                            );
                                            outcomes.push(RcptDeliveryOutcome::Discarded);
                                        }
                                        DeliveryPlan::Deliver { no_store: true, .. } => {
                                            // Case 1: Permanent + Forwarding ON => concurrent direct no-store forward
                                            // with spill-to-store fallback on any error/timeout
                                            let fwd = forwarder.clone();
                                            let st = store.clone();
                                            let ev = events_tx.clone();
                                            let raw_task = raw_arc.clone();
                                            let sum_task = summary.clone();
                                            let from_task = from_str.clone();
                                            let fallback_owner = fallback_owner.clone();
                                            no_store_tasks.spawn(async move {
                                                let DeliveryPlan::Deliver {
                                                    routed_local_part,
                                                    owner_id,
                                                    is_permanent,
                                                    forward_email_enabled,
                                                    forward_email_target,
                                                    forward_webhook_enabled,
                                                    forward_webhook_target,
                                                    ..
                                                } = plan
                                                else {
                                                    return RcptDeliveryOutcome::TempFailure;
                                                };

                                                let fwd_owner = owner_id
                                                    .clone()
                                                    .unwrap_or_else(|| fallback_owner.clone());

                                                let remaining = deadline
                                                    .saturating_duration_since(Instant::now());
                                                let outcome = if remaining.is_zero() {
                                                    crate::forward::ForwardOutcome {
                                                        all_succeeded: false,
                                                        error: Some(
                                                            "Forwarding deadline exceeded; saved to inbox"
                                                                .to_string(),
                                                        ),
                                                    }
                                                } else {
                                                    match timeout(
                                                        remaining,
                                                        fwd.deliver(
                                                            &st,
                                                            now,
                                                            fwd_owner.as_str(),
                                                            &raw_rcpt,
                                                            &from_task,
                                                            is_permanent,
                                                            true,
                                                            forward_email_enabled,
                                                            forward_email_target.as_deref(),
                                                            forward_webhook_enabled,
                                                            forward_webhook_target.as_deref(),
                                                            Arc::clone(&raw_task),
                                                        ),
                                                    )
                                                    .await
                                                    {
                                                        Ok(o) => o,
                                                        Err(_) => crate::forward::ForwardOutcome {
                                                            all_succeeded: false,
                                                            error: Some(
                                                                "Forwarding timed out; saved to inbox"
                                                                    .to_string(),
                                                            ),
                                                        },
                                                    }
                                                };

                                                if outcome.all_succeeded {
                                                    let st_rec = st.clone();
                                                    let lp_rec = routed_local_part.clone();
                                                    let _ = tokio::task::spawn_blocking(move || {
                                                        st_rec.record_forward_outcome(
                                                            &lp_rec, now, None,
                                                        );
                                                    })
                                                    .await;
                                                    tracing::info!(
                                                        peer = %peer_ip,
                                                        local_part = %routed_local_part,
                                                        bytes = byte_len,
                                                        tls = is_tls,
                                                        "Direct-forwarded permanent mail (no-store)"
                                                    );
                                                    let _ = ev.send(MailEvent {
                                                        kind: MailEventKind::Forwarded,
                                                        local_part: routed_local_part,
                                                        owner_id,
                                                    });
                                                    RcptDeliveryOutcome::Delivered
                                                } else {
                                                    // Spill-to-store fallback so mail is never lost!
                                                    let st_spill = st.clone();
                                                    let lp_spill = routed_local_part.clone();
                                                    let from_spill = from_task;
                                                    let rcpt_spill = raw_rcpt;
                                                    let raw_spill = raw_task;
                                                    let sum_spill = sum_task;
                                                    let err_spill = outcome.error.clone();

                                                    match tokio::task::spawn_blocking(move || {
                                                        let res = st_spill.ingest_parsed_message(
                                                            &lp_spill,
                                                            &from_spill,
                                                            &rcpt_spill,
                                                            &raw_spill,
                                                            &sum_spill,
                                                            now,
                                                        );
                                                        if !matches!(res, Err(StoreError::Tombstoned)) {
                                                            st_spill.record_forward_outcome(
                                                                &lp_spill,
                                                                now,
                                                                err_spill.as_deref(),
                                                            );
                                                        }
                                                        res
                                                    })
                                                    .await
                                                    {
                                                        Ok(Ok((msg_id, stored_owner))) => {
                                                            tracing::warn!(
                                                                peer = %peer_ip,
                                                                local_part = %routed_local_part,
                                                                msg_id = %msg_id,
                                                                error = ?outcome.error,
                                                                "Direct forward failed; spilled to permanent inbox"
                                                            );
                                                            let _ = ev.send(MailEvent {
                                                                kind: MailEventKind::Mail,
                                                                local_part: routed_local_part,
                                                                owner_id: stored_owner,
                                                            });
                                                            RcptDeliveryOutcome::Delivered
                                                        }
                                                        Ok(Err(StoreError::Tombstoned)) => {
                                                            tracing::info!(
                                                                peer = %peer_ip,
                                                                local_part = %routed_local_part,
                                                                "Discarded spilled mail for tombstoned address"
                                                            );
                                                            RcptDeliveryOutcome::Discarded
                                                        }
                                                        Ok(Err(StoreError::StorageFull)) => {
                                                            RcptDeliveryOutcome::StorageFull
                                                        }
                                                        _ => RcptDeliveryOutcome::TempFailure,
                                                    }
                                                }
                                            });
                                        }
                                        other => store_plans.push((raw_rcpt, other)),
                                    }
                                }

                                // Process stored deliveries (Case 2 temp locked + forward & Case 3 normal store)
                                for (raw_rcpt, plan) in store_plans {
                                    if let DeliveryPlan::Deliver {
                                        routed_local_part,
                                        owner_id,
                                        is_permanent,
                                        forward_email_enabled,
                                        forward_email_target,
                                        forward_webhook_enabled,
                                        forward_webhook_target,
                                        ..
                                    } = plan
                                    {
                                        let st_store = store.clone();
                                        let lp_store = routed_local_part.clone();
                                        let from_store = from_str.clone();
                                        let rcpt_store = raw_rcpt.clone();
                                        let raw_store = raw_arc.clone();
                                        let sum_store = summary.clone();

                                        match tokio::task::spawn_blocking(move || {
                                            st_store.ingest_parsed_message(
                                                &lp_store,
                                                &from_store,
                                                &rcpt_store,
                                                &raw_store,
                                                &sum_store,
                                                now,
                                            )
                                        })
                                        .await
                                        {
                                            Ok(Ok((msg_id, stored_owner))) => {
                                                tracing::info!(
                                                    peer = %peer_ip,
                                                    local_part = %routed_local_part,
                                                    msg_id = %msg_id,
                                                    bytes = byte_len,
                                                    tls = is_tls,
                                                    "Accepted inbound mail"
                                                );
                                                let _ = events_tx.send(MailEvent {
                                                    kind: MailEventKind::Mail,
                                                    local_part: routed_local_part.clone(),
                                                    owner_id: stored_owner.clone(),
                                                });

                                                // Case 2: Spawn bounded background forward for temporary locked address
                                                if forward_email_enabled || forward_webhook_enabled
                                                {
                                                    if let Some(_slot) =
                                                        forwarder.try_reserve_bg_slot()
                                                    {
                                                        let fwd_bg = forwarder.clone();
                                                        let st_bg = store.clone();
                                                        let raw_bg = raw_arc.clone();
                                                        let from_bg = from_str.clone();
                                                        let rcpt_bg = raw_rcpt.clone();
                                                        let lp_bg = routed_local_part;
                                                        let owner_bg = owner_id
                                                            .or(stored_owner)
                                                            .unwrap_or_else(|| {
                                                                fallback_owner.clone()
                                                            });
                                                        tokio::spawn(async move {
                                                            let _slot = _slot;
                                                            let bg_now = Store::now_secs();
                                                            let outcome = fwd_bg
                                                                .deliver(
                                                                    &st_bg,
                                                                    bg_now,
                                                                    owner_bg.as_str(),
                                                                    &rcpt_bg,
                                                                    &from_bg,
                                                                    is_permanent,
                                                                    false,
                                                                    forward_email_enabled,
                                                                    forward_email_target.as_deref(),
                                                                    forward_webhook_enabled,
                                                                    forward_webhook_target
                                                                        .as_deref(),
                                                                    raw_bg,
                                                                )
                                                                .await;
                                                            let _ = tokio::task::spawn_blocking(
                                                                move || {
                                                                    st_bg.record_forward_outcome(
                                                                        &lp_bg,
                                                                        Store::now_secs(),
                                                                        outcome.error.as_deref(),
                                                                    );
                                                                },
                                                            )
                                                            .await;
                                                        });
                                                    } else {
                                                        tracing::warn!(
                                                            local_part = %routed_local_part,
                                                            "Background forward queue busy; skipping forward (message saved to inbox)"
                                                        );
                                                        let st_bg = store.clone();
                                                        let lp_busy = routed_local_part.clone();
                                                        tokio::spawn(async move {
                                                            let _ = tokio::task::spawn_blocking(move || {
                                                                st_bg.record_forward_outcome(
                                                                    &lp_busy,
                                                                    Store::now_secs(),
                                                                    Some("Background forward queue busy; message saved to inbox"),
                                                                );
                                                            }).await;
                                                        });
                                                    }
                                                }
                                                outcomes.push(RcptDeliveryOutcome::Delivered);
                                            }
                                            Ok(Err(StoreError::Tombstoned)) => {
                                                tracing::info!(
                                                    peer = %peer_ip,
                                                    local_part = %routed_local_part,
                                                    "Discarded mail for tombstoned address"
                                                );
                                                outcomes.push(RcptDeliveryOutcome::Discarded);
                                            }
                                            Ok(Err(StoreError::StorageFull)) => {
                                                outcomes.push(RcptDeliveryOutcome::StorageFull);
                                            }
                                            _ => {
                                                outcomes.push(RcptDeliveryOutcome::TempFailure);
                                            }
                                        }
                                    }
                                }

                                // Wait for all concurrent no-store forward tasks
                                while let Some(joined) = no_store_tasks.join_next().await {
                                    match joined {
                                        Ok(outcome) => outcomes.push(outcome),
                                        Err(_) => outcomes.push(RcptDeliveryOutcome::TempFailure),
                                    }
                                }

                                let (reply, partial_failure) = select_data_reply(&outcomes);
                                if partial_failure {
                                    tracing::warn!(
                                        peer = %peer_ip,
                                        outcomes = ?outcomes,
                                        "Partial delivery failure across recipients; returning 250 to avoid duplicate retries"
                                    );
                                }
                                reply
                            }
                            _ => "451 4.3.0 Temporary local storage failure",
                        };

                        if write_line(reader.get_mut(), reply).await.is_err() {
                            return;
                        }
                    }
                    Ok(Ok(DataReadResult::TooLarge)) => {
                        tracker
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_msg(peer.ip());
                        let _ = write_line(
                            reader.get_mut(),
                            "552 5.3.4 Message size exceeds fixed maximum",
                        )
                        .await;
                        return;
                    }
                    Ok(Ok(DataReadResult::Busy)) => {
                        let _ =
                            write_line(reader.get_mut(), "451 4.3.0 Server busy, try again later")
                                .await;
                        return;
                    }
                    Ok(Err(_)) | Err(_) => return,
                }
            }
            "RSET" => {
                mail_from = None;
                rcpt_to.clear();
                rcpt_seen.clear();
                let _ = write_line(reader.get_mut(), "250 2.0.0 Ok").await;
            }
            "NOOP" => {
                let _ = write_line(reader.get_mut(), "250 2.0.0 Ok").await;
            }
            "VRFY" => {
                let _ = write_line(
                    reader.get_mut(),
                    "252 2.0.0 Cannot VRFY user, but will accept message",
                )
                .await;
            }
            "EXPN" | "HELP" | "AUTH" | "BDAT" | "ETRN" | "TURN" => {
                let _ = write_line(reader.get_mut(), "502 5.5.1 Command not implemented").await;
            }
            "QUIT" => {
                let _ = write_line(reader.get_mut(), "221 2.0.0 Bye").await;
                return;
            }
            _ => {
                let _ = write_line(reader.get_mut(), "500 5.5.2 Command not recognized").await;
            }
        }
    }
}

enum ReadLineStatus {
    Ok,
    Eof,
    TooLong,
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
) -> std::io::Result<ReadLineStatus> {
    out.clear();
    loop {
        let available = timeout(READ_TIMEOUT, reader.fill_buf())
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "read timeout"))??;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(ReadLineStatus::Eof);
            }
            return Ok(ReadLineStatus::Ok);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_len {
                reader.consume(take);
                return Ok(ReadLineStatus::TooLong);
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(ReadLineStatus::Ok);
        } else {
            let len = available.len();
            if out.len() + len > max_len {
                reader.consume(len);
                return Ok(ReadLineStatus::TooLong);
            }
            out.extend_from_slice(available);
            reader.consume(len);
        }
    }
}

enum DataReadResult {
    Ok(Vec<u8>, Vec<OwnedSemaphorePermit>),
    TooLarge,
    Busy,
}

async fn read_smtp_data<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    byte_budget: &Arc<Semaphore>,
) -> std::io::Result<DataReadResult> {
    let mut data = Vec::with_capacity(4096);
    let mut line = Vec::with_capacity(1024);
    let mut held_kib: usize = 0;
    let mut permits: Vec<OwnedSemaphorePermit> = Vec::new();
    // True at start of DATA (immediately following `DATA\r\n`) and whenever
    // the previous line terminated with a proper CRLF. Prevents bare-LF SMTP
    // smuggling sequences like `<LF>.<CRLF>` from terminating DATA early.
    let mut prev_ended_crlf = true;

    loop {
        match read_bounded_line(reader, &mut line, MAX_DATA_LINE_BYTES).await? {
            ReadLineStatus::Ok => {}
            ReadLineStatus::Eof => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "EOF inside DATA",
                ));
            }
            ReadLineStatus::TooLong => return Ok(DataReadResult::TooLarge),
        }

        // Strict RFC 5321 end-of-data sequence: <CRLF>.<CRLF>
        if prev_ended_crlf && line == b".\r\n" {
            return Ok(DataReadResult::Ok(data, permits));
        }

        // RFC 5321 transparency: strip leading dot on lines beginning with ".."
        let slice = if prev_ended_crlf && line.starts_with(b"..") {
            &line[1..]
        } else {
            &line[..]
        };
        prev_ended_crlf = line.ends_with(b"\r\n");

        let next_len = data.len() + slice.len();
        if next_len > max_bytes {
            return Ok(DataReadResult::TooLarge);
        }

        // Acquire global in-flight DATA byte budget in 64 KiB steps
        let needed_kib = next_len.div_ceil(1024);
        if needed_kib > held_kib {
            let chunk_kib = (needed_kib - held_kib)
                .max(64)
                .min(max_bytes.div_ceil(1024).saturating_sub(held_kib).max(1));
            match timeout(
                Duration::from_secs(10),
                byte_budget.clone().acquire_many_owned(chunk_kib as u32),
            )
            .await
            {
                Ok(Ok(p)) => {
                    held_kib += chunk_kib;
                    permits.push(p);
                }
                _ => return Ok(DataReadResult::Busy),
            }
        }

        data.extend_from_slice(slice);
    }
}

async fn write_line<W: AsyncWriteExt + Unpin>(writer: &mut W, msg: &str) -> std::io::Result<()> {
    timeout(WRITE_TIMEOUT, async {
        writer.write_all(msg.as_bytes()).await?;
        writer.write_all(b"\r\n").await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "write timeout"))?
}

fn parse_envelope_addr(arg: &str, prefix: &str) -> Option<String> {
    let head = arg.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = arg[prefix.len()..].trim();
    if let Some(after_lt) = rest.strip_prefix('<') {
        let end = after_lt.find('>')?;
        Some(after_lt[..end].trim().to_string())
    } else {
        let token = rest.split_whitespace().next()?;
        if token.is_empty() {
            None
        } else {
            Some(token.to_string())
        }
    }
}

fn parse_size_param(arg: &str) -> Option<usize> {
    for part in arg.split_whitespace() {
        if let Some((k, v)) = part.split_once('=')
            && k.eq_ignore_ascii_case("SIZE")
            && let Ok(n) = v.parse::<usize>()
        {
            return Some(n);
        }
    }
    None
}

#[cfg(test)]
mod rate_tracker_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn check_msg_rate_does_not_mutate_or_allocate() {
        let mut tracker = RateTracker::default();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

        // Unseen IP check must not allocate a map entry
        assert!(tracker.check_msg_rate(ip, 2));
        assert!(tracker.msg_timestamps.is_empty());

        // Rejected (limit=0) must not allocate a map entry
        assert!(!tracker.check_msg_rate(ip, 0));
        assert!(tracker.msg_timestamps.is_empty());

        // Recording consumes quota; checking again still does not increment
        tracker.record_msg(ip);
        assert!(tracker.check_msg_rate(ip, 2));
        assert!(tracker.check_msg_rate(ip, 2));
        assert_eq!(tracker.msg_timestamps.get(&ip).map(|q| q.len()), Some(1));

        tracker.record_msg(ip);
        assert!(!tracker.check_msg_rate(ip, 2));
        assert_eq!(tracker.msg_timestamps.get(&ip).map(|q| q.len()), Some(2));
    }

    #[tokio::test]
    async fn read_smtp_data_blocks_bare_lf_smuggling() {
        let budget = Arc::new(Semaphore::new(1024));

        // Bare LF before ".\r\n" and bare ".\n" must NOT terminate DATA early.
        // Only a true "<CRLF>.<CRLF>" ends the message.
        let wire = b"Header: ok\r\n\r\nline1\n.\r\nMAIL FROM:<smuggled@evil>\r\n.\n..kept\r\n..unstuffed\r\n.\r\nTRAILING";
        let mut reader = TokioBufReader::new(&wire[..]);
        let res = read_smtp_data(&mut reader, 64 * 1024, &budget)
            .await
            .expect("read_smtp_data failed");
        let DataReadResult::Ok(data, _permits) = res else {
            panic!("expected DataReadResult::Ok");
        };
        assert_eq!(
            data,
            b"Header: ok\r\n\r\nline1\n.\r\nMAIL FROM:<smuggled@evil>\r\n.\n..kept\r\n.unstuffed\r\n"
        );

        // Empty body immediately terminated by ".\r\n" after "DATA\r\n" still works.
        let empty_wire = b".\r\n";
        let mut empty_reader = TokioBufReader::new(&empty_wire[..]);
        let res_empty = read_smtp_data(&mut empty_reader, 64 * 1024, &budget)
            .await
            .expect("empty read_smtp_data failed");
        let DataReadResult::Ok(empty_data, _) = res_empty else {
            panic!("expected DataReadResult::Ok for empty body");
        };
        assert!(empty_data.is_empty());
    }
}
