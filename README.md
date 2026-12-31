# Firm DB Explorer

React+Vite+TypeScript frontend, Python `app.py` API unchanged. Markup
fragments in `src/fragments/` and `src/styles.css` are verbatim from legacy
`static/index.html`; behaviour in `src/legacy.ts` is the legacy inline script
moved unchanged (window assignments for inline handlers, plus getters/setters
for the module-scope `page`/`backupPage`/`schemaFilter`/`browseState` that
inline handlers assign). Rendered DOM/look identical; content tests pin
extracted text + DOM ids vs legacy. Theme is set pre-paint by the verbatim legacy inline script in
`index.html`; the run-ui CDN CSS/JS tags are the legacy ones, unchanged.
`@firm/run-ui` is declared (`github:itsr04nx/run-ui#7e2c7bf`) with the Vite
alias and tsconfig paths pointing at `node_modules/@firm/run-ui/src/index.ts`,
but at that pin the package's `files` field excludes `src/` and no `prepare`
script builds `dist/`, so the aliased file does not exist after install and
`getTheme()` cannot be imported yet (see TODO in `src/main.tsx`). The package
was not vendored; once run-ui ships `src/` or a built `dist/`, add the
`getTheme()` import in `src/main.tsx`.

Init timing: the legacy script waited for `DOMContentLoaded`, which may
already have fired when the React effect runs, so `src/legacy.ts` calls
`init()` immediately when `document.readyState !== 'loading'` and otherwise
keeps the `DOMContentLoaded` listener. That is the only legacy-script change.

Auth/RBAC is unchanged: `GET /` (and the Vite `/assets/*` shell assets, same
exposure as the shell) are served without an app-level check, with Authelia
in front via nginx; `/api/health` is public; every other `/api/*` route
still requires `_check_rbac` (admins or dba group from trusted
Remote-User/Remote-Groups headers, local-admin fallback for local/untrusted
peers). No API routes were added, removed, or re-gated.

`app.py` serves `dist/index.html` when present and falls back to legacy
`static/index.html`. Dev: `npm run dev` (proxies /api to 127.0.0.1:17174).
Build: `npm run build`. CI: lint/typecheck/test/build/secret scan.

Rollback: remove `dist/` (legacy shell serves again) or revert the refactor
commit, then restart `homelab-db-explorer`.
