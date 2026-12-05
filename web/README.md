# email-proxy dashboard (web/)

The dashboard served at `/` is written in TypeScript here and compiled to a single
minified IIFE at `../static/app.js`, which the Rust server embeds at compile time
(`include_str!("../static/app.js")` in `src/http.rs`) and serves from an
auth-gated `/app.js` route. The CSP is `script-src 'self'`: the bundle must stay a
same-origin classic script, so the output format is IIFE with no `import`/`export`
tokens and no globals leaking.

The build emits three committed artifacts from readable sources under `src/`:

- `static/app.js` — JS bundle, minified onto ONE line (template literals are
  lowered to string concatenation via `supported: {"template-literal": false}`,
  which makes esbuild escape every newline; no post-processing needed).
- `static/app.css` — the dashboard stylesheet, extracted from the HTML shell,
  minified by esbuild and served auth-gated at `/app.css` (CSP `style-src 'self'`).
- `static/index.html` — the HTML shell, minified by html-minifier-terser
  (collapseWhitespace + removeComments; boolean attributes like `defer`, `hidden`,
  `checked` are preserved).

## Commands

```sh
pnpm install   # pnpm 10 (see packageManager in package.json), Node 22
pnpm check     # tsc --noEmit, strict mode
pnpm test      # node --test (tests compiled by esbuild, no extra deps)
pnpm build     # esbuild + html-minifier-terser -> ../static/ (deterministic output)
```

All `static/` artifacts are committed. CI runs `pnpm check && pnpm test && pnpm build`
and then `git diff --exit-code -- static/` — if you change anything under `src/`,
rebuild and commit the artifacts together.

## Module layout

| Module | Responsibility |
| --- | --- |
| `types.ts` | API DTOs mirrored from `src/store.rs`, `src/http.rs`, `src/mime.rs` (`Option<T>` → `T \| null`) |
| `state.ts` | `AppState` + singleton (leaf) |
| `dom.ts` | `mustEl()` strict / `el()` nullable lookups, `esc()` (leaf) |
| `format.ts` | time/size/duration formatters (leaf) |
| `config.ts` | dynamic-config TTL resolution (`*_ttl_secs` with legacy fallbacks) + labels |
| `actions.ts` | typed action registry; the only seam between feature modules (leaf) |
| `toast.ts` | toast + clipboard (leaf) |
| `password.ts` | address-password modal promise (leaf) |
| `api.ts` | `api()` fetch wrapper, password header injection, secure download |
| `sidebar.ts` | address cards, permanent/locked lists |
| `inbox.ts` | `loadMe`, `openInbox`, inbox shell + header |
| `forward.ts` | forwarding bar (toggles, copy mode, per-address overrides) |
| `messages.ts` | message list + open |
| `reader.ts` | message reader, iframe/theme/remote-images handling |
| `settings.ts` | forwarding settings modal |
| `generate.ts` | lookup, generate, permanent-slot modal wiring |
| `events.ts` | SSE connection, debounced refresh, visibility handling |
| `main.ts` | composition root: wires `actions`, then init sequence + static wiring |
| `index.html` | readable HTML shell (minified -> `static/index.html`) |
| `app.css` | readable stylesheet (minified -> `static/app.css`) |

## Import architecture (acyclic)

The import graph of `src/*.ts` is a DAG with **zero cycles**. Feature modules
(`inbox`, `sidebar`, `forward`, `settings`, `messages`, `reader`, `events`) never
import each other. They depend only on leaves (`state`, `dom`, `format`, `config`,
`toast`, `password`, `api`, `types`) plus the `actions` registry. `main.ts` is the
composition root: it imports the feature implementations, fills
`wireActions({...})` once, then registers DOM handlers and starts `init()`.

`api` also avoids importing the SSE module: `main.ts` installs
`setSessionExpiredHandler(closeEvents)`, so a 401 can still tear down the stream.

Consequences:

- No hoisted-function/TDZ convention is required; any module may export `const`
  or arrow values safely.
- To add a cross-feature call, add a method to `AppActions`, implement it in the
  owning module, and wire it in `main.ts` — never import another feature module
  directly.
- `test/import-graph.test.ts` parses every local import under `src/` and fails on
  any cycle (or unresolved local import), so `pnpm test` enforces this rule.

## Tests

`pnpm test` compiles `test/*.test.ts` with the existing esbuild dev dependency
into a temporary directory and runs Node's built-in test runner (`node --test`).
It covers the import-graph cycle detector, `format.ts` (including `fmtDuration`),
`dom.ts` (`esc`), and `api.ts` (`passwordForPath`). No test artifacts are written
into the repository and no new packages are required.

## Manual smoke-test checklist (after nontrivial rewrites)

CI typechecks and rebuilds the bundle but cannot click the UI. Verify manually:

1. AUTH_MODE=none: lock an address with a password, reopen it (password modal +
   `X-Inbox-Password` re-prompt on failure), attachment download uses secureDownload.
2. SSE: with an inbox open, send mail to it — list refreshes automatically
   (250 ms debounce); forwarded-mail toast appears when forwarding fires.
3. Reader: HTML/plain toggle, dark/light theme toggle, "Load remote images" /
   "Block remote images" banner round-trip (frame cache must not re-render on theme
   re-click), Extend expiry, Delete message, Download .eml.
4. Forwarding bar: enable email/webhook toggles (blocks when unset), copy-mode
   select, per-address overrides form save/clear.
5. Top controls: lookup any address, generate random (with lock + password in
   AUTH_MODE=none), create a permanent slot with custom and random local parts.
6. Auth expiry: clear the auth header/cookie — next API call reloads to login.
