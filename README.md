# email-proxy

A small, self-contained disposable mail server: a public SMTP receiver with a
built-in web UI, per-address retention, locking, quotas and forwarding
(relay email or Discord webhook). One Rust binary, SQLite storage, no runtime
dependencies beyond the OS.

```
                    ┌────────────────────────────────────┐
 MX (port 25) ────► │  email-proxy                       │
                    │  ├─ SMTP server (STARTTLS)         │
                    │  ├─ HTTP API + web UI  (loopback)  │◄──── reverse proxy (TLS, auth)
                    │  └─ SQLite store + blob files      │
                    └────────────────────────────────────┘
```

- **SMTP on `0.0.0.0:25`** — receives mail for any address at your domain
  (catch-all). STARTTLS, size/rate/connection limits, SMTP-smuggling-safe.
- **HTTP on `127.0.0.1:18025`** — REST API, SSE live updates and the web UI.
  Loopback-only by design: put an authenticating reverse proxy (nginx, Caddy,
  Traefik, etc.) in front, or use `AUTH_MODE=none` on a private network. The app
  itself has no login system.

## Features

- Catch-all inboxes, readable instantly; optional per-address locking (private)
  and permanent slots
- Automatic retention: unread/read TTLs, extension on open, tombstone
  cooldown after releasing an address (no mail leaks to the next user)
- Forwarding to an email address (via authenticated SMTP relay, with per-account
  recipient confirmation & permanent opt-out) and/or a Discord webhook, with
  daily quotas, loop prevention, and feature toggles to disable either channel
  completely
- HTML mail rendered sanitized (ammonia) inside a sandboxed iframe; remote
  images blocked unless explicitly enabled
- Quotas and anti-DoS limits everywhere: message size, per-address caps,
  per-IP connection and message-rate limits, SSE caps, inflight byte budgets
- Single-file SQLite storage, gzip-compressed message blobs on disk, janitor
  for expired data and orphaned blobs

## Prerequisites

- **Docker** (easiest — see `compose.yml` or prebuilt images on GHCR), **or**
- **Prebuilt Linux binaries** (`amd64` / `arm64`) from [GitHub Releases](https://github.com/Infarctus/email-proxy/releases), **or**
- **Build from source**: Linux/Unix, Rust 1.89+ (edition 2024), and a C compiler (`gcc`/`cc`) for bundled SQLite and `ring`.

## Quickstart

### Docker Compose

```sh
# Either edit MAIL_DOMAIN, SMTP_HOSTNAME, PUBLIC_ORIGIN and INTERNAL_AUTH_TOKEN in
# compose.yml, or mount a config file: copy deploy/email-proxy.toml.example to
# ./email-proxy.toml, uncomment CONFIG_FILE and the config volume in compose.yml.
# (Builds locally by default, or uncomment `image: ghcr.io/infarctus/email-proxy:latest`.)
docker compose up -d
```

Inside the container, SMTP binds unprivileged port `2525` (published as host `25:2525`), HTTP binds `18025` (published loopback-only as `127.0.0.1:18025:18025`), and data is stored in `/data`. Because `compose.yml` defaults to `AUTH_MODE: header`, `http://127.0.0.1:18025` returns `401` until fronted by an authenticating proxy (or set `AUTH_MODE: none` on a private network).

### Local (from source)

```sh
cargo build --release

MAIL_DOMAIN=example.org \
SMTP_BIND=127.0.0.1:2525 \
PUBLIC_ORIGIN=http://127.0.0.1:18025 \
DATA_DIR=/tmp/email-proxy-data \
AUTH_MODE=none \
./target/release/email-proxy
```

Open `http://127.0.0.1:18025` directly when `AUTH_MODE=none` is set. To test header auth locally instead, omit `AUTH_MODE=none` and send `X-Auth-User`:

```sh
curl -H 'X-Auth-User: 100001' http://127.0.0.1:18025/api/me
```

A file-based local run is equivalent. Copy the annotated example to
`./email-proxy.toml` (picked up automatically) and adjust `data_dir`, `smtp_bind`
and `[auth]` first: the example assumes a systemd install with a privileged SMTP
port and `/var/lib/email-proxy/data`.

```sh
cp deploy/email-proxy.toml.example email-proxy.toml
$EDITOR email-proxy.toml
./target/release/email-proxy
```

`GET /healthz` is unauthenticated. It returns `200 ok` when both the SMTP
listener is alive and the SQLite database responds to a `SELECT 1` probe, or
`503` with `smtp down` / `db error` otherwise. You can also invoke
`email-proxy --healthcheck` directly (used by the built-in Docker `HEALTHCHECK`
with no `curl` dependency).

`GET /metrics` exposes operational counters and gauges in the Prometheus text
exposition format (`email_proxy_` prefix). It is protected by the same
authentication boundary as the rest of the HTTP API (including
`INTERNAL_AUTH_TOKEN` in `AUTH_MODE=header`), and the reverse-proxy templates
in `deploy/` block `/metrics` externally so only local/loopback scrapers can
read operational metrics. Exported series cover SMTP connections and message
outcomes, forwarding attempts/successes/failures per channel, spill-to-store
fallbacks, active SSE streams, live storage message/byte totals, and `smtp_up`.

## The auth contract

The app has no user accounts of its own. Two authentication modes are
supported, selected with `AUTH_MODE`:

### `AUTH_MODE=header` (default)

The app trusts two request headers that your fronting proxy must set (and
strip from client traffic):

- `X-Auth-User` — user ID, an opaque identifier of **1–64 characters** from
  `[A-Za-z0-9._@-]`. Numeric OAuth IDs, Keycloak `sub` UUIDs, emails and
  usernames all work; pick whatever claim your identity provider guarantees
  to be stable and unique (prefer `sub`).
- `X-Auth-Name` — optional display name, percent-encoded UTF-8

Additionally, set a shared secret between the proxy and the app
(`INTERNAL_AUTH_TOKEN`, compared in constant time via the `X-Internal-Auth`
header). Without it, any local process able to reach the loopback port could
impersonate any user ID — the app logs a warning at startup when it is unset.
See `deploy/email-proxy-internal-auth.conf.example`.

Any OIDC/OAuth provider works, since the app only sees the gateway-injected
headers. For Keycloak there is a ready-made oauth2-proxy + nginx example in
`deploy/keycloak-oauth2-proxy.conf.example`; Authentik, authelia or a small
custom `auth_request` sidecar work the same way.

### `AUTH_MODE=none`

No authentication at all: every request is served as a single fixed user
(`anonymous` / `Anonymous` by default, configurable via
`AUTH_ANONYMOUS_USER_ID` / `AUTH_ANONYMOUS_USER_NAME`). Useful for local
testing or fully private deployments. Startup refuses a non-loopback
`HTTP_BIND` (anything other than `127.0.0.0/8`, `::1`, or `localhost`) unless
`AUTH_NONE_ALLOW_NON_LOOPBACK=1` is explicitly set, and the app logs a loud
warning at startup; only run this mode when the HTTP listener is unreachable by
untrusted parties (keep `HTTP_BIND=127.0.0.1:...` or guard it with a firewall).
If `INTERNAL_AUTH_TOKEN` is set, it is still enforced in `AUTH_MODE=none`
(requests missing or mismatching `INTERNAL_AUTH_HEADER` get `401`).

Because there is no account to tie addresses to, this mode changes the
address model:

- **Permanent slots are disabled.** Creating or promoting a permanent address
  returns `403` (the UI hides the permanent-slot section entirely).
- **Locking an address requires a password** (10–128 chars, hashed with
  argon2, with exponential lockout after repeated wrong attempts). The lock is
  not tied to the anonymous identity; anyone who knows the password can open,
  read, extend or delete the mailbox (including its `base+tag` aliases), and
  anyone without it gets `403 Password required` / `403 Incorrect password`
  (`429` during backoff).
- Note that per-user caps (`MAX_LOCKS_PER_USER`, `MAX_SSE_PER_USER`) apply to
  the single shared anonymous identity in `AUTH_MODE=none` (i.e. globally across
  the instance).
- The dashboard prompts for the password when opening a locked inbox and
  sends it as the `X-Inbox-Password` header on every gated API call (it is
  never written to disk; keep it per browser session only). API clients pass
  the same header, or `"password"` in the JSON body for
  `POST /api/addresses/{lp}/lock` and `POST /api/addresses/generate`.
- The address list shows every currently password-locked address, since they
  all belong to the single anonymous identity.

### Auth configuration variables

In the config file these live under `[auth]` (`mode`, `user_header`,
`name_header`, `internal_header`, `anonymous_user_id`, `anonymous_user_name`,
`allow_none_non_loopback`, `allow_header_without_internal_token`) and
`[security]` (`internal_auth_token`). The
environment names below keep working and override the file.

| Variable | Default | Purpose |
|---|---|---|
| `AUTH_MODE` | `header` | `header` (trust gateway headers) or `none` (no authentication) |
| `AUTH_USER_HEADER` | `X-Auth-User` | Header carrying the user ID |
| `AUTH_NAME_HEADER` | `X-Auth-Name` | Header carrying the display name |
| `INTERNAL_AUTH_HEADER` | `X-Internal-Auth` | Header carrying the gateway shared secret |
| `AUTH_ANONYMOUS_USER_ID` | `anonymous` | Fixed user ID in `none` mode |
| `AUTH_ANONYMOUS_USER_NAME` | `Anonymous` | Fixed display name in `none` mode |
| `AUTH_NONE_ALLOW_NON_LOOPBACK` | `false` | Set to `1` to allow `AUTH_MODE=none` on a non-loopback `HTTP_BIND` |
| `AUTH_HEADER_ALLOW_NO_INTERNAL_TOKEN` | `false` | Set to `1` to allow `AUTH_MODE=header` on a non-loopback `HTTP_BIND` without `INTERNAL_AUTH_TOKEN` |

## Configuration

Configuration lives in one TOML file. `deploy/email-proxy.toml.example`
documents every key; copy it and edit. The app reads the first of:

1. `CONFIG_FILE`, if set — and that path must exist, so a typo or a broken
   mount is a startup error instead of a silent default. An empty value
   disables file discovery altogether (pure environment-variable operation);
2. `/etc/email-proxy/config.toml` (systemd deployments);
3. `./email-proxy.toml` in the working directory.

Every section and key is optional, so a partial file changes only what it
mentions, and no file at all behaves exactly like the old environment-only
setup. Three properties are worth knowing:

- **Unknown keys are rejected.** A misspelled key fails startup with the file
  name and line, instead of being silently ignored the way an unknown or
  unparsable environment variable is.
- **Values are typed.** Durations take `30m`, `24h`, `90d` or plain seconds;
  sizes take `512KiB`, `15MiB`, `1GiB` or plain bytes; booleans are `true`/`false`.
- **Environment variables still work and override the file**, keeping Docker,
  Kubernetes and secret stores working unchanged.

Precedence, highest first: environment variable, config file, built-in default.
Derived defaults are unchanged: `smtp_hostname` comes from `mail_domain`,
`public_origin` from `mail_domain`, `relay.from` from `mail_domain`, and
`relay.tls` from `relay.port` (smtps on 465, else starttls).

A file holding `INTERNAL_AUTH_TOKEN` or a relay password should be `chmod 600`
(or `root:email-proxy` with `0640`); the app warns at startup when such a file is
group-writable or accessible to anyone outside its group. Relative paths inside the file (`data_dir`,
TLS paths) resolve against the working directory, not against the file's own
directory — which is why the systemd unit pins `WorkingDirectory`.

The container image bakes `SMTP_BIND`, `HTTP_BIND` and `DATA_DIR` in as image
environment variables. Environment variables win over the file, so those three
keys in a mounted `config.toml` have no effect inside the container; set your own
values in compose's `environment:` (which beats the image values) if you need
something different. Omitting them from compose does not cancel the image ones.
For the same reason, drop `MAIL_DOMAIN`, `SMTP_HOSTNAME`, `PUBLIC_ORIGIN` and
`AUTH_MODE` from `compose.yml` when you switch it to a mounted file, and make
sure the file is readable by uid `10001`.

### Environment variables (override layer)

The names below are unchanged — the file is simply the primary source now. A
variable that is unset defers to the file, then to the built-in default.

| Variable | Default | Purpose |
|---|---|---|
| `MAIL_DOMAIN` | `example.org` | Domain the server accepts mail for (catch-all) |
| `SMTP_HOSTNAME` | `mx.<MAIL_DOMAIN>` | Hostname announced in SMTP banners |
| `SMTP_BIND` | `0.0.0.0:25` | SMTP listen address |
| `HTTP_BIND` | `127.0.0.1:18025` | HTTP listen address |
| `DATA_DIR` | `./data` | SQLite DB + blob storage directory |
| `PUBLIC_ORIGIN` | `https://inbox.<MAIL_DOMAIN>` | Public origin used by the CSRF guard and `Host` allowlist |
| `ALLOWED_HOSTS` | *(unset)* | Optional comma-separated extra `Host` values allowed beyond `PUBLIC_ORIGIN` and loopback |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | *(unset)* | PEM files for SMTP STARTTLS (disabled if unset); reloaded on SIGHUP |
| `INTERNAL_AUTH_TOKEN` | *(unset)* | Shared secret required in `X-Internal-Auth` (required on non-loopback `header` binds unless opted out; header configurable via `INTERNAL_AUTH_HEADER`) |
| `RUST_LOG` | `info` | Log filter (`tracing` syntax) |

Retention (file section `[retention]`, durations): `UNREAD_TTL_SECS` (24h),
`READ_TTL_SECS` (4h), `PERMANENT_UNREAD_TTL_SECS` (7d),
`PERMANENT_READ_TTL_SECS` (24h), `IDLE_UNLOCKED_TTL_SECS` (24h),
`TOMBSTONE_TTL_SECS` (90d), `LOCK_DURATION_SECS` (7d),
`MAX_LOCK_HORIZON_SECS` (7d).

Limits (`[limits]` and `[forwarding]`, sizes; storage byte quotas count compressed on-disk blob sizes while UI message sizes report uncompressed RFC 5322 bytes):
`MAX_MESSAGE_BYTES` (15 MiB), `MAX_RECIPIENTS` (20),
`MAX_TOTAL_BYTES` (1 GiB), `MAX_UNCLAIMED_BYTES` (256 MiB, FIFO-evicted),
`MAX_UNCLAIMED_MESSAGES` (500, FIFO-evicted), `MAX_MESSAGES_PER_ADDRESS` (100),
`MAX_BYTES_PER_ADDRESS` (64 MiB), `MAX_LOCKS_PER_USER` (50),
`MAX_PERMANENT_PER_USER` (5), `MAX_CONNS_PER_IP` (10),
`MAX_SMTP_CONNS_GLOBAL` (128), `MAX_SMTP_INFLIGHT_BYTES` (64 MiB),
`MAX_MSGS_PER_IP_PER_MIN` (30), `MAX_MSGS_PER_IP_PER_DAY` (1000),
`MAX_BYTES_PER_IP_PER_DAY` (256 MiB), `MAX_HTTP_RENDER_INFLIGHT_BYTES` (64 MiB),
`MAX_SSE_PER_USER` (8),
`MAX_PASSWORD_CONCURRENCY` (4, range 1–16),
`MAX_FORWARD_BYTES` (5 MiB), `MAX_FORWARD_INFLIGHT_BYTES` (64 MiB),
`MAX_RELAY_EMAILS_PER_DAY` (100).

**DNS CAA recommendation**: because this server runs a catch-all MX for `MAIL_DOMAIN`, reserved/DCV local parts (`admin`, `administrator`, `hostmaster`, `webmaster`, `postmaster`, `abuse`, etc., and their `+tag` aliases) are rejected at `RCPT` with `550 5.1.1`. As defense in depth against email-based domain validation, also publish a DNS `CAA` record restricting issuance methods (RFC 8657), for example:
`example.org. IN CAA 0 issue "letsencrypt.org; validationmethods=dns-01,http-01"`

Forwarding toggles & verification (file section `[forwarding]`):
- `ENABLE_EMAIL_FORWARDING` (`true`) — set to `false` to completely remove email forwarding from the UI, API (`404`), and SMTP delivery.
- `ENABLE_DISCORD_FORWARDING` (`true`) — set to `false` to completely remove Discord webhook forwarding from the UI, API (`404`), and SMTP delivery. When both are `false`, all forwarding endpoints return `404` and all forwarding controls are hidden.
- `VERIFY_TOKEN_TTL_SECS` (`86400`, 24h) — expiry of email-forwarding confirmation links.
- `MAX_VERIFY_EMAILS_PER_DAY` (`10`) — per-user daily cap on confirmation emails.

Email forwarding requires per-account recipient opt-in: saving a new destination email sends a confirmation email linking to `PUBLIC_ORIGIN/forward/verify?token=...` where the recipient can **confirm** (scoped only to the requesting account; other accounts are never informed and must confirm independently) or **permanently refuse** (blocks all future confirmation and forwarded emails to that address from this server without disclosing refusal to requesters). Make sure your reverse proxy leaves `GET`/`POST /forward/verify` unauthenticated (see `deploy/` examples). Note: when upgrading an existing database to schema v6, previously configured forwarding emails pause safely into inbox storage until confirmed once.

Discord webhook forwarding uploads attachments as real Discord files (up to 10 per message, with at most two messages per forward) and adds bounded inline previews for text-like attachments. Previews may be truncated or converted to Unicode. Uploads preserve the original file bytes after MIME transfer decoding. The proxy requests delivery confirmation from Discord for each message (`wait=true`). Discord's per-file and total upload limits depend on the server's boost tier, so an upload may still be rejected with HTTP 413. If an attachment cannot be uploaded and no inbox copy is kept, the message is retained in the inbox instead of being silently dropped. Attachment contents are sent to Discord, so only configure webhook forwarding for a destination you trust.

Outbound relay (`[relay]`, optional, enables email forwarding): `SMTP_RELAY_HOST`,
`SMTP_RELAY_PORT` (587), `SMTP_RELAY_TLS` (`starttls` or `smtps`),
`SMTP_RELAY_USER`, `SMTP_RELAY_PASS`, `SMTP_RELAY_FROM`. The relay is inactive
until a host is set and email forwarding is enabled, whether those come from the
file or the environment: `ENABLE_EMAIL_FORWARDING=0` discards the whole relay
configuration.

## Production deployment

1. **Bootstrap** a dedicated user and data directory:

   ```sh
   sudo useradd --system --home /var/lib/email-proxy --shell /usr/sbin/nologin email-proxy
   sudo install -d -m 0700 -o email-proxy -g email-proxy /var/lib/email-proxy/data
   ```

2. **Install** the binary and the systemd unit:

   ```sh
   sudo install -m 0755 target/release/email-proxy /usr/local/bin/email-proxy
   sudo install -m 0644 deploy/email-proxy.service /etc/systemd/system/
   # The service reads this file as the email-proxy user, so it must be
   # readable by that group: root:email-proxy with 0640, not root:root 0600.
   sudo install -d -m 0750 -o root -g email-proxy /etc/email-proxy
   sudo install -m 0640 -o root -g email-proxy deploy/email-proxy.toml.example /etc/email-proxy/config.toml
   # edit /etc/email-proxy/config.toml: your domain, origins, TLS paths and
   # AUTH_MODE. The service finds it there without any CONFIG_FILE.
   sudo systemctl daemon-reload && sudo systemctl enable --now email-proxy
   ```

3. **Front with a reverse proxy (pick one)**:
   - **nginx**: copy `deploy/email-proxy.conf` to `/etc/nginx/conf.d/`, point it at your `auth_request` backend (see `deploy/keycloak-oauth2-proxy.conf.example` for a full Keycloak + oauth2-proxy setup), install the shared-secret snippet (`deploy/email-proxy-internal-auth.conf.example`), then `sudo nginx -t && sudo systemctl reload nginx`.
   - **Caddy**: see `deploy/Caddyfile.example` — includes both a zero-IdP **Basic Auth** setup for solo/small-team use (each username becomes an isolated mailbox owner) and a `forward_auth` setup for Authelia/Authentik.
   - **Traefik**: see `deploy/traefik-labels.example.yml` — Docker Compose override with ForwardAuth or BasicAuth + `X-Internal-Auth` and SSE flushing.
   - **Private / Tailscale only (no public UI)**: run with `AUTH_MODE=none` and expose `127.0.0.1:18025` only on your tailnet (e.g. `tailscale serve --bg http://127.0.0.1:18025` with `PUBLIC_ORIGIN=https://<node>.<tailnet>.ts.net`).

4. **DNS**: point an MX record at your host (e.g. `MX example.org -> mx.example.org`),
   an A/AAAA record for the MX hostname, and one for the web host. Get a
   Let's Encrypt certificate and sync it into the app's TLS paths —
   `deploy/sync-tls.sh` is a ready-made certbot deploy hook: it atomically
   copies the cert and sends SIGHUP so STARTTLS reloads without downtime.

5. **Email forwarding (optional)**: most cloud providers block outbound
   TCP 25. Configure an authenticated SMTP relay in the `[relay]` section of
   `/etc/email-proxy/config.toml`, or keep using `/etc/email-proxy/relay.env`
   (see `deploy/relay.env.example`) or container environment variables.

On SELinux systems (Fedora/RHEL), `deploy/email_proxy_nginx.te` is a policy
module allowing nginx to connect to the loopback backend port (after loading it,
label the port with `sudo semanage port -a -t email_proxy_backend_port_t -p tcp 18025`).

## Security notes

- STARTTLS on SMTP; sessions reset state after the TLS handshake (RFC 3207)
- All HTML is sanitized with ammonia and rendered in a sandboxed iframe with
  `default-src 'none'` CSP; attachments download with `nosniff` + sandbox CSP
- SQL is fully parameterized; blob paths are UUID-validated (no traversal)
- Ownership checks are deny-by-default; released addresses blackhole mail
  during the tombstone cooldown
- Rate limits and byte budgets bound memory/CPU per IP and globally
- In `AUTH_MODE=none`, anyone who can reach the HTTP port can subscribe to
  `/api/events?address=<localpart>` and learn that mail arrived for that
  address (metadata only, no message content)

## Development

```sh
cargo test                                # retention, quotas, tombstones, auth, SMTP+HTTP e2e, SSE, forwarding
cargo clippy --all-targets -- -D warnings # zero warnings enforced in CI
cargo fmt --check
```

### Frontend (dashboard)

The dashboard is TypeScript under `web/`, bundled to a minified single-line
`static/app.js` which the server embeds at compile time (`include_str!` in
`src/http.rs`). The CSS lives in its own minified `static/app.css` (served at
`/app.css`) and the HTML shell `static/index.html` is minified as well; readable
sources are `web/src/index.html` and `web/src/app.css`. All build artifacts are
committed so Rust-only builds (Docker, releases) need no Node toolchain; CI
rebuilds them and fails if a committed asset is stale.

```sh
cd web
pnpm install        # pnpm 10, Node 22
pnpm check          # tsc --noEmit (strict)
pnpm build          # esbuild + html-minifier-terser -> ../static/ (minified)
```

See `web/README.md` for the module layout and its import-cycle rule.

## License

[MIT](LICENSE)
