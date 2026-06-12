# `supersecure/skill/scripts/` — helper script reference

Every script here is **Node ESM**, stdlib-only, read-only against the user's
filesystem (only `pin.mjs` writes, and only to harness command dirs in cwd).
All scripts emit a **single JSON value** to stdout, write human-friendly
messages to stderr, and exit `0` even when they find issues — exit `1` is
reserved for genuine script errors (bad args, missing inputs, network failure).
See `.supercode/CONTRACTS.md` §5 for the contract.

This README is the canonical place to look up a script's CLI signature and
output shape. When SKILL.md or any `reference/*.md` invokes a script, the JSON
that comes back conforms to the schemas here.

---

## `context.mjs`

Quick situational sweep of the cwd. Used as the first step in every workflow.

```
node skill/scripts/context.mjs [dir]
```

```json
{
  "dir": "/abs/path",
  "stack": { "framework": "Express|Next.js|...", "language": "TypeScript|...",
             "packageManager": "npm|pnpm|...", "deployHints": ["vercel", "docker"] },
  "scope": "api|frontend|fullstack|static-site|unknown",
  "complianceHints": ["GDPR", "PCI-DSS"],
  "threatModel": false,
  "authTargets": false
}
```

Emits `NO_THREATMODEL` / `NO_AUTH_TARGETS` to stderr when the corresponding
files are missing. Internally delegates to `stack-detect.mjs`.

---

## `stack-detect.mjs`

Detects framework, language, and package manager from manifest files.

```
node skill/scripts/stack-detect.mjs [dir]
```

```json
{
  "dir": "/abs/path",
  "framework": "Express|Next.js|Nest.js|Django|Flask|FastAPI|Rails|Spring|Laravel|...",
  "language": "TypeScript|JavaScript|Python|Ruby|Java|Go|PHP|C#|...",
  "packageManager": "npm|pnpm|yarn|bun|pip|poetry|bundler|maven|gradle|...",
  "deployHints": ["vercel", "netlify", "docker", "github-actions"],
  "manifests": ["package.json", "go.mod"]
}
```

Reads `package.json`, `requirements.txt`, `pyproject.toml`, `Gemfile`,
`pom.xml`, `build.gradle*`, `go.mod`, `composer.json`, and `*.csproj`.
Returns `null` framework/language when nothing recognizable is present.

---

## `secret-scan.mjs`

Regex scan for committed secrets. Walks the tree skipping `node_modules`,
`.git`, lockfiles, and binary extensions. Caps each file at 1 MB.

```
node skill/scripts/secret-scan.mjs [dir]
```

```json
[
  {
    "file": "config/prod.js",
    "line": 12,
    "type": "aws-access-key|stripe-live|github-pat|jwt|db-url-postgres|...",
    "severity": "P0|P1|P2",
    "snippet": "const KEY = \"AKIA…EXAMPLE\""
  }
]
```

Patterns: AWS IAM, GCP service-account, Azure storage keys/SAS, GitHub
PATs/OAuth, Slack tokens, Stripe live/test, SendGrid, Mailgun, Twilio,
private-key PEM blocks, npm/PyPI tokens, DB URLs with embedded credentials,
plus a "generic-secret" rule on `secret|password|api_key = "…"` patterns.
Committed `.env*` files are reported as `committed-env-file` (P0) or
`env-file-present` (P2) depending on whether `git ls-files` knows about them.

---

## `headers-check.mjs`

Fetch a URL (HEAD first, GET fallback) and grade common security headers.
**Probing — only run after `probe-auth.mjs` returns `authorized:true`.**

```
node skill/scripts/headers-check.mjs <url>
```

```json
{
  "url": "https://example.com",
  "finalUrl": "https://example.com/",
  "status": 200,
  "headers": {
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "content-security-policy": null,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": null,
    "permissions-policy": null,
    "server": "nginx",
    "x-powered-by": null
  },
  "findings": [
    { "header": "Content-Security-Policy", "status": "missing",
      "severity": "P2", "recommendation": "..." }
  ]
}
```

Headers graded: HSTS, CSP (+ Report-Only), X-Frame-Options vs CSP
`frame-ancestors`, X-Content-Type-Options, Referrer-Policy,
Permissions-Policy, plus info-disclosure on `Server` / `X-Powered-By`.

---

## `csp-eval.mjs`

Parse a CSP string, or fetch a URL and parse the response header.

```
node skill/scripts/csp-eval.mjs "<csp-string> | <url>"
```

```json
{
  "input": "<arg>",
  "source": "string|url",
  "csp": "default-src 'self'; ...",
  "reportOnly": null,
  "directives": { "default-src": ["'self'"], "script-src": ["'self'", "'nonce-abc'"] },
  "findings": [
    { "directive": "script-src", "severity": "P1", "issue": "unsafe-inline",
      "recommendation": "..." }
  ]
}
```

Flags: `'unsafe-inline'`, `'unsafe-eval'`, wildcard sources, `data:` /
`blob:` in script-src, scheme-only sources (`https:`), missing
`default-src` / `object-src 'none'` / `frame-ancestors` / `base-uri` /
`form-action` / `upgrade-insecure-requests`, `strict-dynamic` without a
matching nonce/hash, and report-only-without-enforce.

---

## `cors-eval.mjs`

Send OPTIONS preflight + GET with five test `Origin` headers and grade the
CORS response. **Probing — gate on `probe-auth.mjs`.**

```
node skill/scripts/cors-eval.mjs <url>
```

```json
{
  "url": "https://api.example.com/users/me",
  "tests": [
    { "label": "same-origin",  "origin": "https://api.example.com", "preflight": {...}, "get": {...}, "observed": {...} },
    { "label": "evil.com",     "origin": "https://evil.com", ... },
    { "label": "null",         "origin": "null", ... },
    { "label": "www-toggled",  "origin": "https://www.api.example.com", ... },
    { "label": "file-scheme",  "origin": "file://", ... }
  ],
  "findings": [
    { "severity": "P0", "issue": "origin-reflection-with-credentials",
      "detail": "Server reflected Origin \"https://evil.com\" and allows credentials.",
      "origin": "https://evil.com" }
  ]
}
```

Detects: origin reflection (with and without `Access-Control-Allow-Credentials`),
`null` origin allowed, wildcard ACAO + credentials, plain wildcard ACAO,
and sensitive headers leaked via `Access-Control-Expose-Headers`.

---

## `cookie-check.mjs`

Fetch a URL and grade every `Set-Cookie` header. **Probing — gate on `probe-auth.mjs`.**

```
node skill/scripts/cookie-check.mjs <url>
```

```json
[
  {
    "name": "session_id",
    "raw": "session_id=abc; Path=/; HttpOnly",
    "attrs": {
      "Secure": false, "HttpOnly": true, "SameSite": null, "Path": "/",
      "Domain": null, "Max_Age": null, "Expires": null, "Partitioned": false
    },
    "findings": [
      { "severity": "P1", "issue": "missing-secure",
        "recommendation": "Add Secure attribute (HTTPS only)." }
    ]
  }
]
```

Flags: missing `Secure` on HTTPS, missing `HttpOnly` on session-shaped
names (`session|sid|jsessionid|auth|token|jwt|csrf|...`), missing
`SameSite`, `SameSite=None` without `Secure` (P0), `__Host-`/`__Secure-`
prefix violations, and Domain leading-dot legacy syntax.

---

## `sri-check.mjs`

Scan HTML files (or fetched HTML) for external `<script>` / `<link>`
tags missing `integrity`.

```
node skill/scripts/sri-check.mjs <dir-or-file-or-url>
```

```json
[
  {
    "file": "public/index.html",
    "line": 18,
    "tag": "script",
    "src": "https://cdn.example.com/lib.js",
    "has_integrity": false,
    "has_crossorigin": false,
    "severity": "P2",
    "recommendation": "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"`."
  }
]
```

Local sources (`./`, `/`, `..`) are not flagged. Templating engines
recognised: `.html`, `.htm`, `.ejs`, `.njk`, `.hbs`, `.handlebars`.

---

## `redirect-check.mjs`

Per-language taint grep from HTTP request sources to redirect sinks.

```
node skill/scripts/redirect-check.mjs [dir]
```

```json
[
  {
    "file": "src/auth.js",
    "sourceLine": 22,
    "sinkLine": 25,
    "source": "req.query.next",
    "sink": "res.redirect",
    "snippet": "const dest = req.query.next; | res.redirect(dest);"
  }
]
```

Window: 10 lines (a tainted variable counts if assigned within the prior
10 lines). Language coverage: Node (`res.redirect`, `res.location`,
`writeHead(Location:)`), Python (`HttpResponseRedirect`, `redirect`,
`RedirectResponse`), Ruby (`redirect_to`, `redirect_back`), PHP
(`header("Location: ")`), Java/Spring (`"redirect:" +`, `sendRedirect`),
Go (`http.Redirect`, `c.Redirect`), .NET (`Response.Redirect`).

---

## `dep-audit.mjs`

Detect the project's package manager and run the matching audit tool.

```
node skill/scripts/dep-audit.mjs [dir]
```

```json
{
  "dir": "/abs/path",
  "tool": "npm|pnpm|yarn|pip-audit|bundler-audit|composer-audit|govulncheck|cargo-audit|null",
  "available": true,
  "findings": [
    { "package": "lodash", "severity": "high", "range": "<4.17.21",
      "title": "Prototype Pollution", "cves": ["GHSA-..."], "fix": "4.17.21" }
  ],
  "rawSummary": null,
  "error": null
}
```

Tools without an installed binary return `{ available: false, error: "<tool> not installed" }`
rather than crashing. The same `findings[]` shape is used across tools; per-tool
extras (CVEs, fix versions) are stamped in best-effort.

---

## `taint-grep.mjs`

Generic source→sink taint grep across mixed-language repos. The default
sources cover all major web frameworks; the default sinks cover SQL,
shell, code evaluation, DOM XSS, file system, and redirects.

```
node skill/scripts/taint-grep.mjs [dir] [--window N] [--sources <comma>] [--sinks <comma>]
```

```json
[
  {
    "file": "routes/items.js",
    "sourceLine": 41,
    "sinkLine": 43,
    "source": "req.body.id",
    "sink": ".query(",
    "snippet": "const id = req.body.id; | db.query('SELECT ... WHERE id=' + id);"
  }
]
```

`--sources` / `--sinks` accept comma-separated regex fragments that
replace the defaults. Window defaults to 10 lines.

---

## `ban-check.mjs`

Compile patterns from `SECURITY.bans.json` (architect-owned, repo root)
and grep the target tree.

```
node skill/scripts/ban-check.mjs [dir] [--bans <path>]
```

```json
[
  {
    "id": "no-eval",
    "file": "src/templates.js",
    "line": 11,
    "severity": "P1",
    "message": "eval() is banned — use JSON.parse / Function refusal.",
    "related": "reference/injection.md",
    "snippet": "return eval(template);"
  }
]
```

Bans schema (one entry per pattern):

```json
{ "id": "no-eval", "pattern": "\\beval\\s*\\(",
  "flags": "g", "message": "...", "severity": "P1",
  "related": "reference/injection.md" }
```

Exits `1` only if the bans file is missing or invalid. Pattern compile
errors are logged to stderr; the script keeps going with the surviving rules.

---

## `probe-auth.mjs`

**Load-bearing safety gate.** Run *before* any other probe script. The
`SKILL.md` setup-gate step refuses to proceed unless this returns
`authorized:true` for the target.

```
node skill/scripts/probe-auth.mjs <url>
```

```json
{
  "authorized": false,
  "reason": "missing-file | stale-file | origin-not-listed | bad-url | ok",
  "origin": "https://example.com",
  "expires_in_days": 17,
  "file": "/abs/path/.supersecure/authorized-targets.txt",
  "detail": "Origin \"https://example.com\" is not listed in .supersecure/authorized-targets.txt."
}
```

Rules:
- Reads `.supersecure/authorized-targets.txt` from cwd.
- One origin per line; `#` comments and blank lines ignored.
- mtime must be within **30 days** (touch the file or re-add to re-confirm).
- Origin normalization: lowercase `scheme://host[:port]`, with default
  ports stripped, no path/query/fragment.
- `SUPERSECURE_NOW=<unix-ms>` overrides "now" for testing.

Exit code is **always 0** (per CONTRACTS.md §5) — the `authorized` flag
in the JSON is the contract.

---

## `pin.mjs`

Pin / unpin / list `supersecure` slash shortcuts in detected harness
command dirs (Claude Code, Cursor, Continue, Aider).

```
node skill/scripts/pin.mjs pin   <command> [--commands <path>] [--cwd <dir>]
node skill/scripts/pin.mjs unpin <command> [--commands <path>] [--cwd <dir>]
node skill/scripts/pin.mjs list  [--cwd <dir>]
```

```json
{
  "action": "pin|unpin|list",
  "command": "review",
  "cwd": "/abs/path",
  "result": "ok|error",
  "harnesses": [
    { "harness": "claude-code", "dir": ".claude/commands",
      "file": ".claude/commands/review.md", "status": "pinned|unpinned|absent|error" }
  ]
}
```

- Validates the command against `shared/contracts/commands.json` (default)
  or `skill/scripts/command-metadata.json` (fallback).
- Aliases are resolved.
- Only writes inside the cwd's harness dirs — never `~/.claude/`.
- `unpin` is idempotent (`absent` status when the file isn't there).

---

## Cross-references

- The script contract: `.supercode/CONTRACTS.md §5`
- The ban-list contract: `.supercode/CONTRACTS.md §8`
- The commands contract: `.supercode/CONTRACTS.md §6`
- The probe-auth contract: `.supercode/CONTRACTS.md §7`
- The 30-day authorization window and refusal message: `SPEC.md §Authorization gating`
