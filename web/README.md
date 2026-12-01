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
pnpm build     # esbuild + html-minifier-terser -> ../static/ (deterministic output)
```

All `static/` artifacts are committed. CI runs `pnpm check && pnpm build` and then
`git diff --exit-code -- static/` — if you change anything under `src/`, rebuild and
commit the artifacts together.

## Module layout

| Module | Responsibility |
| --- | --- |
| `types.ts` | API DTOs mirrored from `src/store.rs`, `src/http.rs`, `src/mime.rs` (`Option<T>` → `T \| null`) |
| `state.ts` | `AppState` + singleton (leaf) |
| `dom.ts` | `$()` lookup, `esc()` (leaf) |
| `format.ts` | time/size formatters (leaf) |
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
| `main.ts` | entry: init sequence + static wiring |
| `index.html` | readable HTML shell (minified -> `static/index.html`) |
| `app.css` | readable stylesheet (minified -> `static/app.css`) |

## Import-cycle rule (important)

Eight modules form one strongly connected component:
{api, events, inbox, sidebar, forward, settings, messages, reader}. Its cycles
include `inbox ↔ sidebar`, `inbox ↔ forward`, `inbox → forward → settings → inbox`,
`inbox ↔ messages ↔ reader`, `api → events → inbox → api` and
`events → sidebar → inbox → events`. They are safe under one hard rule, which
applies to **every export of every module in this SCC** (not just the cycles
listed above):

- Every export that participates in a cycle **must be a hoisted `function`
  declaration**. Never a `const` arrow function, never `export default`.
- Reason: function declarations are initialized during module instantiation, so a
  cyclic importer always receives a callable binding. A `const` export read before
  its declaring module finished evaluating throws a TDZ error at page load — and
  nothing in `tsc` or the bundler reliably catches it.
- No module may *read* a cross-cycle exported value during evaluation; reads only
  happen inside function bodies. (Module-private constants are fine.)
- Leaf modules with no cycles (`state`, `dom`, `format`, `toast`, `password`,
  `types`) may freely export `const` values.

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
