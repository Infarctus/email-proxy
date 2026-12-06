use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader as TokioBufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::config::Config;
use crate::forward::Forwarder;
use crate::http::{MailEvent, MailEventKind};
use crate::metrics::Metrics;
use crate::mime;
use crate::store::{DeliveryPlan, Store, StoreError};

const MAX_CMD_LINE_BYTES: usize = 4096;
const MAX_DATA_LINE_BYTES: usize = 65536;
const PRE_EHLO_READ_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DATA_READ_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_SESSION_DURATION: Duration = Duration::from_secs(300);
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
    } else if storage_full > 0 && temp_failure == 0 {
        ("452 4.3.1 Insufficient system storage", delivered > 0)
    } else {
        ("451 4.3.0 Temporary local storage failure", delivered > 0)
    }
}

pub type SharedTls = Arc<RwLock<Option<TlsAcceptor>>>;

pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, String> {
    let certs = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("failed to open TLS cert {}: {e}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse TLS cert PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS cert file contains no certificates".to_string());
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("failed to load TLS key {}: {e}", key_path.display()))?;

    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS cert/key pair: {e}"))?;

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Normalize peer IPs for per-client connection and message rate tracking:
/// IPv4-mapped IPv6 addresses collapse to IPv4, and native IPv6 addresses
/// normalize to their `/48` prefix so a sender with a routed allocation cannot
/// trivially multiply connection/rate slots across `/64` subnets.
pub(crate) fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            let prefix = u128::from(v6) & (!0u128 << 80);
            IpAddr::V6(std::net::Ipv6Addr::from(prefix))
        }
    }
}

#[derive(Default)]
struct RateTracker {
    active_conns: HashMap<IpAddr, usize>,
    msg_timestamps: HashMap<IpAddr, VecDeque<Instant>>,
    daily_usage: HashMap<IpAddr, (i64, usize, u64)>,
}

impl RateTracker {
    fn try_acquire_conn(&mut self, ip: IpAddr, max: usize) -> bool {
        let key = rate_limit_key(ip);
        let count = self.active_conns.entry(key).or_insert(0);
        if *count >= max {
            return false;
        }
        *count += 1;
        true
    }

    fn release_conn(&mut self, ip: IpAddr) {
        let key = rate_limit_key(ip);
        if let Some(count) = self.active_conns.get_mut(&key) {
            if *count <= 1 {
                self.active_conns.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }

    fn check_msg_rate(&mut self, ip: IpAddr, max_per_min: usize) -> bool {
        if max_per_min == 0 {
            return false;
        }
        let key = rate_limit_key(ip);
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        if let Some(q) = self.msg_timestamps.get_mut(&key) {
            while q.front().is_some_and(|t| *t < cutoff) {
                q.pop_front();
            }
            let allowed = q.len() < max_per_min;
            if q.is_empty() {
                self.msg_timestamps.remove(&key);
            }
            allowed
        } else {
            true
        }
    }

    fn record_msg(&mut self, ip: IpAddr) {
        let key = rate_limit_key(ip);
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let q = self.msg_timestamps.entry(key).or_default();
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

    fn check_daily_quota(
        &self,
        ip: IpAddr,
        day_key: i64,
        max_msgs: usize,
        max_bytes: u64,
        incoming_bytes: u64,
    ) -> bool {
        if max_msgs == 0 || incoming_bytes > max_bytes {
            return false;
        }
        let key = rate_limit_key(ip);
        match self.daily_usage.get(&key) {
            Some(&(stored_day, msgs, bytes)) if stored_day == day_key => {
                msgs < max_msgs && bytes.saturating_add(incoming_bytes) <= max_bytes
            }
            _ => true,
        }
    }

    fn record_daily_usage(&mut self, ip: IpAddr, day_key: i64, bytes: u64) {
        let key = rate_limit_key(ip);
        let entry = self.daily_usage.entry(key).or_insert((day_key, 0, 0));
        if entry.0 != day_key {
            *entry = (day_key, 0, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.2 = entry.2.saturating_add(bytes);
        if self.daily_usage.len() > 4096 {
            self.daily_usage.retain(|_, (d, _, _)| *d == day_key);
        }
    }
}

struct ConnGuard {
    tracker: Arc<Mutex<RateTracker>>,
    metrics: Metrics,
    ip: IpAddr,
    _global_permit: OwnedSemaphorePermit,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.metrics.smtp_connection_closed();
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

#[cfg(test)]
pub async fn serve(
    listener: TcpListener,
    config: Arc<Config>,
    store: Store,
    tls: SharedTls,
    events_tx: broadcast::Sender<MailEvent>,
    forwarder: Forwarder,
) -> std::io::Result<()> {
    serve_with_metrics(
        listener,
        config,
        store,
        tls,
        events_tx,
        forwarder,
        Metrics::new(),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn serve_with_metrics(
    listener: TcpListener,
    config: Arc<Config>,
    store: Store,
    tls: SharedTls,
    events_tx: broadcast::Sender<MailEvent>,
    forwarder: Forwarder,
    metrics: Metrics,
) -> std::io::Result<()> {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    serve_with_shutdown(
        listener,
        config,
        store,
        tls,
        events_tx,
        forwarder,
        metrics,
        shutdown_rx,
    )
    .await
}

const SMTP_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

#[allow(clippy::too_many_arguments)]
pub async fn serve_with_shutdown(
    listener: TcpListener,
    config: Arc<Config>,
    store: Store,
    tls: SharedTls,
    events_tx: broadcast::Sender<MailEvent>,
    forwarder: Forwarder,
    metrics: Metrics,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let tracker = Arc::new(Mutex::new(RateTracker::default()));
    let global_conns = Arc::new(Semaphore::new(config.max_smtp_conns_global));
    let data_byte_budget = Arc::new(Semaphore::new(
        (config.max_smtp_inflight_bytes / 1024).max(1024),
    ));
    let mut active_tasks: JoinSet<()> = JoinSet::new();

    loop {
        while active_tasks.try_join_next().is_some() {}

        let accept_res = tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (stream, peer) = match accept_res {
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
            metrics.smtp_connection_rejected_global();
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
            metrics.smtp_connection_rejected_per_ip();
            let _ = stream.try_write(b"421 4.7.0 Too many concurrent connections from your IP\r\n");
            drop(stream);
            continue;
        }

        metrics.smtp_connection_opened();
        let guard = ConnGuard {
            tracker: tracker.clone(),
            metrics: metrics.clone(),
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
        let conn_metrics = metrics.clone();

        active_tasks.spawn(async move {
            let _guard = guard;
            handle_connection(
                stream,
                peer,
                cfg,
                st,
                tls_ref,
                trk,
                ev,
                fwd,
                data_budget,
                conn_metrics,
            )
            .await;
        });
    }

    drop(listener);
    if !active_tasks.is_empty() {
        tracing::info!(
            active = active_tasks.len(),
            "SMTP listener stopped; draining active connections"
        );
        let drained = timeout(SMTP_SHUTDOWN_DRAIN_TIMEOUT, async {
            while active_tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                remaining = active_tasks.len(),
                "SMTP shutdown drain timed out; aborting remaining connections"
            );
            active_tasks.abort_all();
        }
    }
    Ok(())
}

struct Session {
    peer: SocketAddr,
    config: Arc<Config>,
    store: Store,
    tls: SharedTls,
    tracker: Arc<Mutex<RateTracker>>,
    events_tx: broadcast::Sender<MailEvent>,
    forwarder: Forwarder,
    data_byte_budget: Arc<Semaphore>,
    metrics: Metrics,
    is_tls: bool,
    greeted: bool,
    session_deadline: Instant,
    mail_from: Option<String>,
    rcpt_to: Vec<(String, String)>,
    rcpt_seen: HashSet<String>,
}

enum Next {
    Continue,
    Close,
    StartTls(TlsAcceptor),
}

impl Session {
    fn reset_envelope(&mut self) {
        self.mail_from = None;
        self.rcpt_to.clear();
        self.rcpt_seen.clear();
    }

    fn record_msg(&self, bytes: u64) {
        let day_key = Store::now_secs() / 86_400;
        let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.record_msg(self.peer.ip());
        tracker.record_daily_usage(self.peer.ip(), day_key, bytes);
    }

    fn remaining_session_time(&self) -> Duration {
        self.session_deadline
            .saturating_duration_since(Instant::now())
    }

    async fn reply(
        &self,
        reader: &mut TokioBufReader<SmtpStream>,
        msg: &str,
    ) -> std::io::Result<()> {
        write_line(reader.get_mut(), msg).await
    }

    async fn run(mut self, mut reader: TokioBufReader<SmtpStream>) {
        if self
            .reply(
                &mut reader,
                &format!("220 {} ESMTP Ready", self.config.smtp_hostname),
            )
            .await
            .is_err()
        {
            return;
        }

        let mut line_buf = Vec::with_capacity(512);
        let mut cmd_count: usize = 0;

        loop {
            let remaining = self.remaining_session_time();
            if remaining.is_zero() {
                let _ = self
                    .reply(&mut reader, "421 4.4.2 Session time limit exceeded")
                    .await;
                return;
            }
            let cmd_timeout = if self.greeted {
                READ_TIMEOUT
            } else {
                PRE_EHLO_READ_TIMEOUT
            }
            .min(remaining);

            line_buf.clear();
            match read_bounded_line_with_timeout(
                &mut reader,
                &mut line_buf,
                MAX_CMD_LINE_BYTES,
                cmd_timeout,
            )
            .await
            {
                Ok(ReadLineStatus::Ok) => {}
                Ok(ReadLineStatus::Eof) => return,
                Ok(ReadLineStatus::TooLong) => {
                    let _ = self.reply(&mut reader, "500 5.5.2 Line too long").await;
                    return;
                }
                Err(_) => return,
            }

            cmd_count += 1;
            if cmd_count > MAX_COMMANDS_PER_SESSION {
                let _ = self
                    .reply(&mut reader, "421 4.4.5 Too many commands, try again later")
                    .await;
                return;
            }

            let line = String::from_utf8_lossy(&line_buf);
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.trim().is_empty() {
                if self
                    .reply(&mut reader, "500 5.5.2 Empty command")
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

            match self.dispatch(&mut reader, verb.as_str(), arg_raw).await {
                Next::Continue => {}
                Next::Close => return,
                Next::StartTls(acceptor) => {
                    let plain = match reader.into_inner() {
                        SmtpStream::Plain(s) => s,
                        SmtpStream::Tls(_) => return,
                    };
                    let tls_timeout = Duration::from_secs(20).min(self.remaining_session_time());
                    if tls_timeout.is_zero() {
                        return;
                    }
                    match timeout(tls_timeout, acceptor.accept(plain)).await {
                        Ok(Ok(tls_stream)) => {
                            reader = TokioBufReader::new(SmtpStream::Tls(Box::new(tls_stream)));
                            self.is_tls = true;
                            self.greeted = false;
                            self.reset_envelope();
                        }
                        _ => return,
                    }
                }
            }
        }
    }

    async fn dispatch(
        &mut self,
        reader: &mut TokioBufReader<SmtpStream>,
        verb: &str,
        arg: &str,
    ) -> Next {
        match verb {
            "EHLO" => self.handle_ehlo(reader, arg).await,
            "HELO" => self.handle_helo(reader, arg).await,
            "STARTTLS" => self.handle_starttls(reader).await,
            "MAIL" => self.handle_mail(reader, arg).await,
            "RCPT" => self.handle_rcpt(reader, arg).await,
            "DATA" => self.handle_data(reader).await,
            "RSET" => {
                self.reset_envelope();
                let _ = self.reply(reader, "250 2.0.0 Ok").await;
                Next::Continue
            }
            "NOOP" => {
                let _ = self.reply(reader, "250 2.0.0 Ok").await;
                Next::Continue
            }
            "VRFY" => {
                let _ = self
                    .reply(
                        reader,
                        "252 2.0.0 Cannot VRFY user, but will accept message",
                    )
                    .await;
                Next::Continue
            }
            "EXPN" | "HELP" | "AUTH" | "BDAT" | "ETRN" | "TURN" => {
                let _ = self
                    .reply(reader, "502 5.5.1 Command not implemented")
                    .await;
                Next::Continue
            }
            "QUIT" => {
                let _ = self.reply(reader, "221 2.0.0 Bye").await;
                Next::Close
            }
            _ => {
                let _ = self.reply(reader, "500 5.5.2 Command not recognized").await;
                Next::Continue
            }
        }
    }

    async fn handle_ehlo(&mut self, reader: &mut TokioBufReader<SmtpStream>, arg: &str) -> Next {
        if arg.is_empty() {
            let _ = self.reply(reader, "501 5.5.4 Syntax: EHLO hostname").await;
            return Next::Continue;
        }
        self.greeted = true;
        self.reset_envelope();

        let has_tls = !self.is_tls && self.tls.read().unwrap_or_else(|e| e.into_inner()).is_some();
        let mut lines = vec![
            format!("250-{}", self.config.smtp_hostname),
            format!("250-SIZE {}", self.config.max_message_bytes),
            "250-8BITMIME".to_string(),
        ];
        if has_tls {
            lines.push("250-STARTTLS".to_string());
        }
        lines.push("250 PIPELINING".to_string());
        let resp = lines.join("\r\n");
        if self.reply(reader, &resp).await.is_err() {
            return Next::Close;
        }
        Next::Continue
    }

    async fn handle_helo(&mut self, reader: &mut TokioBufReader<SmtpStream>, arg: &str) -> Next {
        if arg.is_empty() {
            let _ = self.reply(reader, "501 5.5.4 Syntax: HELO hostname").await;
            return Next::Continue;
        }
        self.greeted = true;
        self.reset_envelope();
        if self
            .reply(reader, &format!("250 {}", self.config.smtp_hostname))
            .await
            .is_err()
        {
            return Next::Close;
        }
        Next::Continue
    }

    async fn handle_starttls(&mut self, reader: &mut TokioBufReader<SmtpStream>) -> Next {
        if self.is_tls {
            let _ = self.reply(reader, "503 5.5.1 TLS already active").await;
            return Next::Continue;
        }
        if !reader.buffer().is_empty() {
            let _ = self
                .reply(reader, "501 5.5.4 Pipelining not allowed before STARTTLS")
                .await;
            return Next::Close;
        }
        let acceptor = self.tls.read().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(acceptor) = acceptor else {
            let _ = self.reply(reader, "454 4.7.0 TLS not available").await;
            return Next::Continue;
        };
        if self
            .reply(reader, "220 2.0.0 Ready to start TLS")
            .await
            .is_err()
        {
            return Next::Close;
        }
        Next::StartTls(acceptor)
    }

    async fn handle_mail(&mut self, reader: &mut TokioBufReader<SmtpStream>, arg: &str) -> Next {
        if !self.greeted {
            let _ = self.reply(reader, "503 5.5.1 Send EHLO/HELO first").await;
            return Next::Continue;
        }
        if self.mail_from.is_some() {
            let _ = self
                .reply(reader, "503 5.5.1 Sender already specified")
                .await;
            return Next::Continue;
        }
        let Some(addr) = parse_envelope_addr(arg, "FROM:") else {
            let _ = self
                .reply(reader, "501 5.1.7 Syntax: MAIL FROM:<address>")
                .await;
            return Next::Continue;
        };
        if let Some(declared_size) = parse_size_param(arg)
            && declared_size > self.config.max_message_bytes
        {
            self.metrics.message_rejected_too_large();
            let _ = self
                .reply(reader, "552 5.3.4 Message size exceeds fixed maximum")
                .await;
            return Next::Continue;
        }
        self.mail_from = Some(addr);
        self.rcpt_to.clear();
        self.rcpt_seen.clear();
        let _ = self.reply(reader, "250 2.1.0 Ok").await;
        Next::Continue
    }

    async fn handle_rcpt(&mut self, reader: &mut TokioBufReader<SmtpStream>, arg: &str) -> Next {
        if self.mail_from.is_none() {
            let _ = self
                .reply(reader, "503 5.5.1 Need MAIL command first")
                .await;
            return Next::Continue;
        }
        let Some(raw_addr) = parse_envelope_addr(arg, "TO:") else {
            let _ = self
                .reply(reader, "501 5.1.3 Syntax: RCPT TO:<address>")
                .await;
            return Next::Continue;
        };
        if self.rcpt_to.len() >= self.config.max_recipients {
            let _ = self.reply(reader, "452 4.5.3 Too many recipients").await;
            return Next::Continue;
        }
        let Some((lp_raw, domain_raw)) = raw_addr.rsplit_once('@') else {
            let _ = self
                .reply(reader, "550 5.1.1 Invalid recipient address")
                .await;
            return Next::Continue;
        };
        if !domain_raw.eq_ignore_ascii_case(&self.config.mail_domain) {
            let _ = self.reply(reader, "550 5.7.1 Relaying denied").await;
            return Next::Continue;
        }
        match Store::normalize_local_part(lp_raw, &self.config.mail_domain) {
            Ok(normalized) => {
                if !self.store.is_relay_bounce_local_part(&normalized)
                    && self.store.is_reserved_local_part(&normalized)
                {
                    let _ = self.reply(reader, "550 5.1.1 Mailbox unavailable").await;
                    return Next::Continue;
                }
                if self.rcpt_seen.insert(normalized.clone()) {
                    self.rcpt_to.push((normalized, raw_addr));
                }
                let _ = self.reply(reader, "250 2.1.5 Ok").await;
            }
            Err(_) => {
                let _ = self
                    .reply(reader, "550 5.1.1 Invalid recipient local part")
                    .await;
            }
        }
        Next::Continue
    }

    async fn handle_data(&mut self, reader: &mut TokioBufReader<SmtpStream>) -> Next {
        if self.mail_from.is_none() || self.rcpt_to.is_empty() {
            let _ = self
                .reply(reader, "503 5.5.1 Need MAIL and RCPT commands first")
                .await;
            return Next::Continue;
        }

        let day_key = Store::now_secs() / 86_400;
        let within_rate = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.check_msg_rate(self.peer.ip(), self.config.max_msgs_per_ip_per_min)
                && tracker.check_daily_quota(
                    self.peer.ip(),
                    day_key,
                    self.config.max_msgs_per_ip_per_day,
                    self.config.max_bytes_per_ip_per_day,
                    0,
                )
        };
        if !within_rate {
            self.metrics.message_rejected_rate_limited();
            let _ = self
                .reply(reader, "421 4.7.0 Rate limit exceeded, try again later")
                .await;
            return Next::Close;
        }

        let remaining = self.remaining_session_time();
        if remaining.is_zero() {
            let _ = self
                .reply(reader, "421 4.4.2 Session time limit exceeded")
                .await;
            return Next::Close;
        }

        if self
            .reply(reader, "354 End data with <CR><LF>.<CR><LF>")
            .await
            .is_err()
        {
            return Next::Close;
        }

        match timeout(
            DATA_READ_TIMEOUT.min(remaining),
            read_smtp_data(
                reader,
                self.config.max_message_bytes,
                &self.data_byte_budget,
            ),
        )
        .await
        {
            Ok(Ok(DataReadResult::Ok(raw_bytes, _data_permits))) => {
                let byte_len = raw_bytes.len() as u64;
                let within_daily_bytes = self
                    .tracker
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_daily_quota(
                        self.peer.ip(),
                        day_key,
                        self.config.max_msgs_per_ip_per_day,
                        self.config.max_bytes_per_ip_per_day,
                        byte_len,
                    );
                self.record_msg(byte_len);
                if !within_daily_bytes {
                    self.metrics.message_rejected_rate_limited();
                    let _ = self
                        .reply(
                            reader,
                            "452 4.7.0 Daily byte quota exceeded, try again later",
                        )
                        .await;
                    drop(_data_permits);
                    return Next::Close;
                }
                let reply = self.deliver_data(raw_bytes).await;
                if self.reply(reader, reply).await.is_err() {
                    return Next::Close;
                }
                drop(_data_permits);
                Next::Continue
            }
            Ok(Ok(DataReadResult::TooLarge)) => {
                self.record_msg(self.config.max_message_bytes as u64);
                self.metrics.message_rejected_too_large();
                let _ = self
                    .reply(reader, "552 5.3.4 Message size exceeds fixed maximum")
                    .await;
                Next::Close
            }
            Ok(Ok(DataReadResult::Busy)) => {
                self.metrics.message_rejected_temp_failure();
                let _ = self
                    .reply(reader, "451 4.3.0 Server busy, try again later")
                    .await;
                Next::Close
            }
            Ok(Err(_)) | Err(_) => Next::Close,
        }
    }

    /// Parse the message once, resolve routing for every recipient, then deliver
    /// without holding any store lock across network I/O. Returns the SMTP reply.
    async fn deliver_data(&mut self, raw_bytes: Vec<u8>) -> &'static str {
        let from_str = self.mail_from.take().unwrap_or_default();
        let recipients = std::mem::take(&mut self.rcpt_to);
        self.rcpt_seen.clear();
        let now = Store::now_secs();
        let peer_ip = self.peer.ip();
        let raw_with_trace = prepend_received_header(
            peer_ip,
            &self.config.smtp_hostname,
            self.is_tls,
            now,
            raw_bytes,
        );
        let raw_arc = Arc::new(raw_with_trace);
        let byte_len = raw_arc.len();

        let st_plan = self.store.clone();
        let raw_for_plan = raw_arc.clone();
        let from_for_plan = from_str.clone();
        let plan_res = tokio::task::spawn_blocking(move || {
            let fallback_to = recipients
                .first()
                .map(|(_, raw_rcpt)| raw_rcpt.as_str())
                .unwrap_or("");
            let summary = mime::parse_summary(&raw_for_plan, &from_for_plan, fallback_to);

            let mut seen_routed: HashSet<String> = HashSet::new();
            let mut planned: Vec<(String, DeliveryPlan)> = Vec::with_capacity(recipients.len());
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

        match plan_res {
            Ok(Ok((summary, planned))) => {
                let ctx = DeliveryCtx {
                    store: self.store.clone(),
                    forwarder: self.forwarder.clone(),
                    events_tx: self.events_tx.clone(),
                    metrics: self.metrics.clone(),
                    fallback_owner: self.config.auth.anonymous_user_id.clone(),
                    now,
                    peer_ip,
                    raw: raw_arc,
                    summary: Arc::new(summary),
                    from: from_str,
                    is_tls: self.is_tls,
                    byte_len,
                    deadline: Instant::now() + DATA_FORWARD_DEADLINE,
                };
                deliver_planned(ctx, planned).await
            }
            _ => {
                self.metrics.message_rejected_temp_failure();
                "451 4.3.0 Temporary local storage failure"
            }
        }
    }
}

#[derive(Clone)]
struct DeliveryCtx {
    store: Store,
    forwarder: Forwarder,
    events_tx: broadcast::Sender<MailEvent>,
    metrics: Metrics,
    fallback_owner: String,
    now: i64,
    peer_ip: IpAddr,
    raw: Arc<Vec<u8>>,
    summary: Arc<mime::ParsedSummary>,
    from: String,
    is_tls: bool,
    byte_len: usize,
    deadline: Instant,
}

async fn deliver_planned(ctx: DeliveryCtx, planned: Vec<(String, DeliveryPlan)>) -> &'static str {
    let mut outcomes: Vec<RcptDeliveryOutcome> = Vec::new();
    let mut no_store_tasks: JoinSet<RcptDeliveryOutcome> = JoinSet::new();
    let mut store_plans: Vec<(String, DeliveryPlan)> = Vec::new();

    for (raw_rcpt, plan) in planned {
        match plan {
            DeliveryPlan::Blackhole => {
                tracing::info!(
                    peer = %ctx.peer_ip,
                    rcpt = %raw_rcpt,
                    "Blackholed inbound mail (relay bounce or tombstoned address)"
                );
                ctx.metrics.message_blackholed();
                outcomes.push(RcptDeliveryOutcome::Discarded);
            }
            DeliveryPlan::Deliver { no_store: true, .. } => {
                let task_ctx = ctx.clone();
                no_store_tasks
                    .spawn(async move { forward_without_store(task_ctx, raw_rcpt, plan).await });
            }
            other => store_plans.push((raw_rcpt, other)),
        }
    }

    // Process stored deliveries (Case 2 temp locked + forward & Case 3 normal store)
    for (raw_rcpt, plan) in store_plans {
        if matches!(plan, DeliveryPlan::Deliver { .. }) {
            outcomes.push(store_recipient(&ctx, raw_rcpt, plan).await);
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
    if outcomes
        .iter()
        .any(|o| matches!(o, RcptDeliveryOutcome::Delivered))
    {
        ctx.metrics.message_ingested();
    }
    if outcomes
        .iter()
        .any(|o| matches!(o, RcptDeliveryOutcome::StorageFull))
    {
        ctx.metrics.message_rejected_storage_full();
    }
    if outcomes
        .iter()
        .any(|o| matches!(o, RcptDeliveryOutcome::TempFailure))
    {
        ctx.metrics.message_rejected_temp_failure();
    }
    if partial_failure {
        tracing::warn!(
            peer = %ctx.peer_ip,
            outcomes = ?outcomes,
            reply = %reply,
            "Partial delivery failure across recipients; returning 4xx so sending MTA retries rather than silently dropping failed recipients"
        );
    }
    reply
}

/// Case 1: Permanent + forwarding enabled. Try a direct no-store forward and
/// spill the message into the inbox if forwarding fails or times out.
/// Note: if the outbound relay accepts the message right as `DATA_FORWARD_DEADLINE`
/// expires, the local timeout can trigger spill-to-store as well (preferring a
/// possible duplicate over silent mail loss).
async fn forward_without_store(
    ctx: DeliveryCtx,
    raw_rcpt: String,
    plan: DeliveryPlan,
) -> RcptDeliveryOutcome {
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
        .unwrap_or_else(|| ctx.fallback_owner.clone());

    let remaining = ctx.deadline.saturating_duration_since(Instant::now());
    let outcome = if remaining.is_zero() {
        crate::forward::ForwardOutcome {
            all_succeeded: false,
            error: Some("Forwarding deadline exceeded; saved to inbox".to_string()),
        }
    } else {
        match timeout(
            remaining,
            ctx.forwarder.deliver(
                &ctx.store,
                ctx.now,
                fwd_owner.as_str(),
                &raw_rcpt,
                &ctx.from,
                is_permanent,
                true,
                forward_email_enabled,
                forward_email_target.as_deref(),
                forward_webhook_enabled,
                forward_webhook_target.as_deref(),
                Arc::clone(&ctx.raw),
            ),
        )
        .await
        {
            Ok(o) => o,
            Err(_) => crate::forward::ForwardOutcome {
                all_succeeded: false,
                error: Some("Forwarding timed out; saved to inbox".to_string()),
            },
        }
    };

    if outcome.all_succeeded {
        let st_rec = ctx.store.clone();
        let lp_rec = routed_local_part.clone();
        let now = ctx.now;
        let _ = tokio::task::spawn_blocking(move || {
            st_rec.record_forward_outcome(&lp_rec, now, None);
        })
        .await;
        tracing::info!(
            peer = %ctx.peer_ip,
            local_part = %routed_local_part,
            bytes = ctx.byte_len,
            tls = ctx.is_tls,
            "Direct-forwarded permanent mail (no-store)"
        );
        let _ = ctx.events_tx.send(MailEvent {
            kind: MailEventKind::Forwarded,
            local_part: routed_local_part,
            owner_id,
        });
        RcptDeliveryOutcome::Delivered
    } else {
        // Spill-to-store fallback so mail is never lost!
        let st_spill = ctx.store.clone();
        let lp_spill = routed_local_part.clone();
        let from_spill = ctx.from.clone();
        let rcpt_spill = raw_rcpt;
        let raw_spill = ctx.raw.clone();
        let sum_spill = ctx.summary.clone();
        let err_spill = outcome.error.clone();
        let now = ctx.now;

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
                st_spill.record_forward_outcome(&lp_spill, now, err_spill.as_deref());
            }
            res
        })
        .await
        {
            Ok(Ok((msg_id, stored_owner))) => {
                ctx.metrics.forward_spilled_to_store();
                tracing::warn!(
                    peer = %ctx.peer_ip,
                    local_part = %routed_local_part,
                    msg_id = %msg_id,
                    error = ?outcome.error,
                    "Direct forward failed; spilled to permanent inbox"
                );
                let _ = ctx.events_tx.send(MailEvent {
                    kind: MailEventKind::Mail,
                    local_part: routed_local_part,
                    owner_id: stored_owner,
                });
                RcptDeliveryOutcome::Delivered
            }
            Ok(Err(StoreError::Tombstoned)) => {
                ctx.metrics.message_blackholed();
                tracing::info!(
                    peer = %ctx.peer_ip,
                    local_part = %routed_local_part,
                    "Discarded spilled mail for tombstoned address"
                );
                RcptDeliveryOutcome::Discarded
            }
            Ok(Err(StoreError::StorageFull)) => RcptDeliveryOutcome::StorageFull,
            _ => RcptDeliveryOutcome::TempFailure,
        }
    }
}

/// Store one recipient's message, then schedule any per-address forwards.
async fn store_recipient(
    ctx: &DeliveryCtx,
    raw_rcpt: String,
    plan: DeliveryPlan,
) -> RcptDeliveryOutcome {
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

    let st_store = ctx.store.clone();
    let lp_store = routed_local_part.clone();
    let from_store = ctx.from.clone();
    let rcpt_store = raw_rcpt.clone();
    let raw_store = ctx.raw.clone();
    let sum_store = ctx.summary.clone();
    let now = ctx.now;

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
                peer = %ctx.peer_ip,
                local_part = %routed_local_part,
                msg_id = %msg_id,
                bytes = ctx.byte_len,
                tls = ctx.is_tls,
                "Accepted inbound mail"
            );
            let _ = ctx.events_tx.send(MailEvent {
                kind: MailEventKind::Mail,
                local_part: routed_local_part.clone(),
                owner_id: stored_owner.clone(),
            });

            // Case 2: Spawn bounded background forward for temporary locked address
            if forward_email_enabled || forward_webhook_enabled {
                spawn_background_forward(
                    ctx,
                    raw_rcpt,
                    routed_local_part,
                    owner_id,
                    stored_owner,
                    is_permanent,
                    forward_email_enabled,
                    forward_email_target,
                    forward_webhook_enabled,
                    forward_webhook_target,
                );
            }
            RcptDeliveryOutcome::Delivered
        }
        Ok(Err(StoreError::Tombstoned)) => {
            ctx.metrics.message_blackholed();
            tracing::info!(
                peer = %ctx.peer_ip,
                local_part = %routed_local_part,
                "Discarded mail for tombstoned address"
            );
            RcptDeliveryOutcome::Discarded
        }
        Ok(Err(StoreError::StorageFull)) => RcptDeliveryOutcome::StorageFull,
        _ => RcptDeliveryOutcome::TempFailure,
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_background_forward(
    ctx: &DeliveryCtx,
    raw_rcpt: String,
    routed_local_part: String,
    owner_id: Option<String>,
    stored_owner: Option<String>,
    is_permanent: bool,
    forward_email_enabled: bool,
    forward_email_target: Option<String>,
    forward_webhook_enabled: bool,
    forward_webhook_target: Option<String>,
) {
    if let Some(_slot) = ctx.forwarder.try_reserve_bg_slot() {
        let ctx_bg = ctx.clone();
        let raw_bg = ctx.raw.clone();
        let rcpt_bg = raw_rcpt.clone();
        let lp_bg = routed_local_part;
        let owner_bg = owner_id
            .or(stored_owner)
            .unwrap_or_else(|| ctx.fallback_owner.clone());
        tokio::spawn(async move {
            let _slot = _slot;
            let bg_now = Store::now_secs();
            let outcome = ctx_bg
                .forwarder
                .deliver(
                    &ctx_bg.store,
                    bg_now,
                    owner_bg.as_str(),
                    &rcpt_bg,
                    &ctx_bg.from,
                    is_permanent,
                    false,
                    forward_email_enabled,
                    forward_email_target.as_deref(),
                    forward_webhook_enabled,
                    forward_webhook_target.as_deref(),
                    raw_bg,
                )
                .await;
            let _ = tokio::task::spawn_blocking(move || {
                ctx_bg.store.record_forward_outcome(
                    &lp_bg,
                    Store::now_secs(),
                    outcome.error.as_deref(),
                );
            })
            .await;
        });
    } else {
        tracing::warn!(
            local_part = %routed_local_part,
            "Background forward queue busy; skipping forward (message saved to inbox)"
        );
        let st_bg = ctx.store.clone();
        let lp_busy = routed_local_part;
        tokio::spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                st_bg.record_forward_outcome(
                    &lp_busy,
                    Store::now_secs(),
                    Some("Background forward queue busy; message saved to inbox"),
                );
            })
            .await;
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
    metrics: Metrics,
) {
    let session = Session {
        peer,
        config,
        store,
        tls,
        tracker,
        events_tx,
        forwarder,
        data_byte_budget,
        metrics,
        is_tls: false,
        greeted: false,
        session_deadline: Instant::now() + MAX_SESSION_DURATION,
        mail_from: None,
        rcpt_to: Vec::new(),
        rcpt_seen: HashSet::new(),
    };
    let reader = TokioBufReader::new(SmtpStream::Plain(stream));
    session.run(reader).await;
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
    read_bounded_line_with_timeout(reader, out, max_len, READ_TIMEOUT).await
}

async fn read_bounded_line_with_timeout<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
    read_timeout: Duration,
) -> std::io::Result<ReadLineStatus> {
    out.clear();
    loop {
        let available = timeout(read_timeout, reader.fill_buf())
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

pub(crate) fn parse_envelope_addr(arg: &str, prefix: &str) -> Option<String> {
    let head = arg.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = arg[prefix.len()..].trim();
    let candidate = if let Some(after_lt) = rest.strip_prefix('<') {
        let end = after_lt.find('>')?;
        after_lt[..end].trim().to_string()
    } else {
        let token = rest.split_whitespace().next()?;
        if token.is_empty() {
            return None;
        }
        token.to_string()
    };
    if candidate.chars().any(char::is_control) {
        return None;
    }
    Some(candidate)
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

/// Prepend an RFC 5321 §4.4 `Received:` trace header to an inbound message.
fn prepend_received_header(
    peer_ip: IpAddr,
    hostname: &str,
    is_tls: bool,
    now_secs: i64,
    raw: Vec<u8>,
) -> Vec<u8> {
    let proto = if is_tls { "ESMTPS" } else { "ESMTP" };
    let ip_literal = match peer_ip {
        IpAddr::V4(v4) => format!("[{v4}]"),
        IpAddr::V6(v6) => format!("[IPv6:{v6}]"),
    };
    let date = format_rfc2822_utc(now_secs);
    let header = format!("Received: from {ip_literal} by {hostname} with {proto}; {date}\r\n");
    let mut out = Vec::with_capacity(header.len() + raw.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&raw);
    out
}

/// Format a Unix timestamp as an RFC 2822 / RFC 5322 UTC date-time string
/// (e.g. `Thu, 01 Jan 1970 00:00:00 +0000`) without external date crates.
fn format_rfc2822_utc(epoch_secs: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = epoch_secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    // 1970-01-01 was Thursday (index 4).
    let dow = ((days + 4).rem_euclid(7)) as usize;
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        DAYS[dow],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

#[cfg(test)]
mod rate_tracker_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ipv6_rate_limit_normalizes_to_48_and_unmaps_v4() {
        let mut tracker = RateTracker::default();
        let a = IpAddr::V6("2001:db8:abcd:1::1".parse::<Ipv6Addr>().unwrap());
        let b = IpAddr::V6("2001:db8:abcd:2::ffff:2".parse::<Ipv6Addr>().unwrap());
        let other_allocation = IpAddr::V6("2001:db8:abce:1::1".parse::<Ipv6Addr>().unwrap());

        assert_eq!(rate_limit_key(a), rate_limit_key(b));
        assert_ne!(rate_limit_key(a), rate_limit_key(other_allocation));

        assert!(tracker.try_acquire_conn(a, 1));
        assert!(!tracker.try_acquire_conn(b, 1));
        assert!(tracker.try_acquire_conn(other_allocation, 1));
        tracker.release_conn(b);
        assert!(tracker.try_acquire_conn(a, 1));

        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let mapped = IpAddr::V6("::ffff:198.51.100.9".parse::<Ipv6Addr>().unwrap());
        assert_eq!(rate_limit_key(mapped), v4);
    }

    #[test]
    fn received_header_uses_rfc5321_format_and_rfc2822_date() {
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let out =
            prepend_received_header(peer, "mx.example.org", true, 0, b"From: a@b\r\n".to_vec());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Received: from [203.0.113.7] by mx.example.org with ESMTPS; Thu, 01 Jan 1970 00:00:00 +0000\r\nFrom: a@b\r\n"
        );

        let v6 = IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().unwrap());
        let out_v6 =
            prepend_received_header(v6, "mx.example.org", false, 1_700_000_000, Vec::new());
        assert_eq!(
            String::from_utf8(out_v6).unwrap(),
            "Received: from [IPv6:2001:db8::5] by mx.example.org with ESMTP; Tue, 14 Nov 2023 22:13:20 +0000\r\n"
        );
    }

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
