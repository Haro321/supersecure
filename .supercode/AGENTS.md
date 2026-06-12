# `supersecure` — Agent assignments

Read **`.supercode/SPEC.md`** for the goal/scope/acceptance criteria, and **`.supercode/CONTRACTS.md`** for cross-agent contracts (severity ladder, rubric, command vocab, reference template, script contract). Cite those files; do not redefine their contents.

`shared/` is the shared scratch directory. Read/write JSON outputs there if you need to surface state to other agents (e.g., architect publishes the finalized ban list as `shared/contracts/ban-list.json`).

## Sequencing

1. **architect** runs first; everyone else depends on it. Architect ships the taxonomy + rubric + ban list + reference template + command-metadata + SKILL.md.
2. **docs_1**, **docs_2**, **backend** fan out in parallel after architect signals done.
3. **qa** runs last; depends on all four.

---

## Agent 1 — `architect`

### Mission

Establish the foundational structure, ban lists, and entry point. Everyone else cites your work — do not get this wrong.

### Files owned

```
README.md
SECURITY.md
SECURITY.bans.json
install.sh
skill/SKILL.md
skill/scripts/command-metadata.json
skill/reference/init.md             # canonical template + setup flow
skill/reference/audit.md            # rubric + scoring procedure
skill/reference/review.md           # lighter entry verb
skill/reference/harden.md           # remediation workflow
skill/reference/triage.md           # reported-vuln triage
skill/reference/threat-model.md     # STRIDE walkthrough
skill/reference/incident.md         # incident response
skill/reference/probe.md            # live-probe flow + auth gating
```

### Specifics

- **`SKILL.md`** uses the paragraph-length description in `.supercode/SPEC.md` (or improve on it; keep the spirit). Frontmatter fields: `name`, `description`, `version: 0.1.0`, `user-invocable: true`, `argument-hint`, `license: MIT`, `allowed-tools`. Body embeds: posture (~30 lines) → 5-step setup gates → command table (22+3 verbs from CONTRACTS.md §3) → routing rules → absolute bans (compact) → AI slop test (security flavor) → refusal patterns. Target ~200 lines total.
- **`SECURITY.md`** is the operational reference (~300 lines): taxonomy (OWASP 2025 + extensions), severity ladder (P0–P3 verbatim from CONTRACTS.md §1), audit rubric (verbatim from CONTRACTS.md §2), ban lists (table form, with pattern + message + severity + related-doc columns), canonical remediation index.
- **`SECURITY.bans.json`** is the machine-readable mirror of the ban-list table. Schema:
  ```json
  [{"id": "no-eval", "pattern": "\\beval\\s*\\(", "message": "...", "severity": "P1", "related": "reference/injection.md"}]
  ```
  This is what `ban-check.mjs` consumes.
- **`reference/init.md`** is the canonical template — write the cleanest, most exemplary version possible. docs_1 and docs_2 copy its structure. Make sure the "How to fix" section actually shows stack-specific snippets — that's the load-bearing pattern.
- **`reference/audit.md`** is the rubric in action. Worked example: scored audit of a hypothetical Express app, showing all 5 dimensions, scored 0–4, with concrete findings tagged P0–P3.
- **`reference/probe.md`** must contain the quotable refusal message from SPEC §Authorization gating, and gate every probe step on `probe-auth.mjs`.
- **`install.sh`** uses the exact shell script in the plan file. Make it idempotent + safe.
- **`command-metadata.json`** must list ALL 25 verbs (22 + pin/unpin/init) per the schema in CONTRACTS.md §6.
- **`README.md`** has: tagline, install, supported stacks, command vocabulary table (mirrors SKILL.md), "how this differs from `security-review`" callout, license.

### Definition of done

- All files listed above exist.
- `SKILL.md` frontmatter passes `node -e "..."` YAML lint (qa will run this).
- `SECURITY.md` and `CONTRACTS.md` agree on severity ladder, rubric, ban list.
- `SECURITY.bans.json` is valid JSON with ≥30 entries covering the bans listed in SECURITY.md.
- `command-metadata.json` references a `reference/<verb>.md` path for every listed verb (the file may not exist yet from other agents — that's fine, qa verifies the cross-check after).
- Update your status file to **done** when finished.

### Publish for downstream agents

Drop these into `shared/contracts/` so docs_1/docs_2/backend can read them without re-walking your tree:

- `shared/contracts/severity.md` (just the ladder section, copy-pasted from CONTRACTS.md §1)
- `shared/contracts/rubric.md` (copy of CONTRACTS.md §2)
- `shared/contracts/ban-list.json` (copy of `SECURITY.bans.json`)
- `shared/contracts/template.md` (copy of CONTRACTS.md §4 reference template)
- `shared/contracts/commands.json` (copy of `command-metadata.json`)

---

## Agent 2 — `docs_1`

### Mission

Write the network + auth reference docs. 8 docs total.

### Files owned

```
skill/reference/headers.md
skill/reference/csp.md
skill/reference/cors.md
skill/reference/cookies.md
skill/reference/tls.md
skill/reference/auth.md       # covers sessions, authz, IDOR, MFA as sections
skill/reference/jwt.md
skill/reference/oauth.md
```

### Specifics

- **Wait for architect to signal done.** Read `shared/contracts/template.md` and follow it exactly. Read `shared/contracts/severity.md`, `shared/contracts/rubric.md`, and `shared/contracts/ban-list.json` before writing — cite them, don't redefine.
- Every doc has the full 6-section template (What → Fails → Detect → Fix → Severity → References).
- **Stack snippets are mandatory.** Each "How to fix" section must include Express, Next.js, Django, Flask, FastAPI, Rails, Spring snippets where the topic applies. For static-site-only topics (e.g., much of `headers.md`), substitute Cloudflare Pages / Vercel / Netlify config examples.
- **`auth.md`** has sub-sections: Passwords, Sessions, Authorization (RBAC/ABAC), IDOR, MFA. Each gets its own H2/H3.
- **`csp.md`** must reference `scripts/csp-eval.mjs` in the "How to detect" section.
- **`cookies.md`** must reference `scripts/cookie-check.mjs`.
- **`cors.md`** must reference `scripts/cors-eval.mjs` and explicitly cover origin reflection + credentials + wildcard.
- **`headers.md`** must reference `scripts/headers-check.mjs` and `scripts/sri-check.mjs`.
- **`tls.md`** points the user at external tools (testssl.sh, ssllabs) for deep checks; we don't ship a TLS scanner.

### Definition of done

- All 8 files exist, follow the template, cite `SECURITY.md` for severity, don't contradict CONTRACTS.md.
- Each "How to fix" section has at least 3 stack-specific snippets where applicable.
- Update your status file to **done** when finished.

---

## Agent 3 — `docs_2`

### Mission

Write the input/output + crypto + ops + codex + stacks reference docs. 17 docs total.

### Files owned

```
skill/reference/xss.md
skill/reference/csrf.md
skill/reference/injection.md      # covers SQL/NoSQL/cmd/template/LDAP + XXE + deserialization
skill/reference/ssrf.md           # covers open-redirect as a section
skill/reference/upload.md
skill/reference/crypto.md
skill/reference/secrets.md
skill/reference/deps.md
skill/reference/supply-chain.md
skill/reference/rate-limit.md
skill/reference/logging.md
skill/reference/privacy.md
skill/reference/infra.md
skill/reference/api.md
skill/reference/mobile.md
skill/reference/stacks.md         # quick-ref per stack
skill/reference/codex.md          # Claude's own dangerous output patterns to refuse generating
```

### Specifics

- **Wait for architect to signal done.** Read `shared/contracts/template.md` and follow it exactly. Read `shared/contracts/severity.md`, `shared/contracts/rubric.md`, and `shared/contracts/ban-list.json`.
- Every doc has the full 6-section template.
- Stack snippets mandatory (same list as docs_1).
- **`injection.md`** covers SQL, NoSQL, command, template, and LDAP injection + XXE + insecure deserialization as sub-sections.
- **`ssrf.md`** covers open-redirect as a sub-section (folded per CONTRACTS.md §3).
- **`xss.md`** and **`injection.md`** include "Input validation" and "Output encoding" sub-sections (the folded `validate`/`escape` topics).
- **`crypto.md`** explicitly bans rolling-your-own; lists allowed libraries per stack.
- **`secrets.md`** references `scripts/secret-scan.mjs`.
- **`deps.md`** references `scripts/dep-audit.mjs`.
- **`supply-chain.md`** references `scripts/sri-check.mjs`.
- **`stacks.md`** is a quick-reference per supported stack: top-3 must-do hardenings, top-3 must-avoid patterns. ~10–20 lines per stack.
- **`codex.md`** is the unique value of this skill: catalog the dangerous patterns Claude (and other LLMs) commonly emit when generating web code, with refuse-on-sight rewrites. Examples: hand-rolled crypto, custom JWT verifiers, `Math.random()` for tokens, regex email validators presented as XSS protection, ad-hoc rate limiters, hardcoded secrets in tests, `Access-Control-Allow-Origin: *` with credentials, `dangerouslyAllowBrowser`, `disable_csrf` shortcuts, secrets in logs. At least 20 cataloged patterns.

### Definition of done

- All 17 files exist, follow the template, cite `SECURITY.md`, don't contradict CONTRACTS.md.
- `codex.md` has ≥20 cataloged patterns.
- Update your status file to **done** when finished.

---

## Agent 4 — `backend`

### Mission

Write the 14 helper scripts, scripts/README, and the `.supersecure/` example auth file.

### Files owned

```
skill/scripts/context.mjs
skill/scripts/stack-detect.mjs
skill/scripts/secret-scan.mjs
skill/scripts/headers-check.mjs
skill/scripts/csp-eval.mjs
skill/scripts/cors-eval.mjs
skill/scripts/cookie-check.mjs
skill/scripts/sri-check.mjs
skill/scripts/redirect-check.mjs
skill/scripts/dep-audit.mjs
skill/scripts/taint-grep.mjs
skill/scripts/ban-check.mjs
skill/scripts/probe-auth.mjs
skill/scripts/pin.mjs
skill/scripts/README.md
.supersecure/.gitkeep
.supersecure/authorized-targets.txt.example
```

### Specifics

- **Wait for architect to signal done.** Read `shared/contracts/ban-list.json` and `shared/contracts/commands.json` before writing `ban-check.mjs` and `pin.mjs`.
- Every script obeys CONTRACTS.md §5 (Node ESM, JSON stdout, no deps, read-only, exit 0 on findings).

#### Per-script briefs

- **`context.mjs`** — sweeps cwd: detects stack (calls `stack-detect.mjs` logic inline OR exec), checks for `.supersecure/threatmodel.md` (returns `NO_THREATMODEL` if absent), checks for `.supersecure/authorized-targets.txt`, reports compliance flags inferred from comments/configs (e.g., GDPR signals from `cookie-consent` code). Output: `{stack, scope, complianceHints, threatModel: bool, authTargets: bool}`. Mirror impeccable's `context.mjs` pattern.
- **`stack-detect.mjs`** — reads `package.json`, `requirements.txt`, `Gemfile`, `pom.xml`, `go.mod`, `*.csproj`. Output: `{framework: "Express"|"Next.js"|..., language, packageManager, deployHints: ["vercel"|"netlify"|...]}`.
- **`secret-scan.mjs`** — regex scan for AWS/GCP/Azure keys, GitHub/Slack/Stripe tokens, JWT secrets, hex API keys, DB connection strings, `.env` files committed to git. Output: array of `{file, line, type, severity, snippet}`.
- **`headers-check.mjs`** — fetch URL (HEAD then GET), check for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. Output: `{url, headers: {name: value|null}, findings: [{header, status: "missing|weak|ok", severity, recommendation}]}`. Uses `node:https`/`node:http` only.
- **`csp-eval.mjs`** — takes a CSP string (or URL), parses directives, flags `unsafe-inline`, `unsafe-eval`, `data:`, `*`, missing `default-src`, mixed report-only/enforce. Output: `{csp, directives: {...}, findings: [...]}`.
- **`cors-eval.mjs`** — takes URL, sends OPTIONS preflight + GET with varied `Origin: ...` headers (5 test origins: same-origin, evil.com, null, www.target, file://). Detects origin reflection, `Access-Control-Allow-Credentials: true` + wildcard origin, exposed-headers leakage. Output: `{url, tests: [...], findings: [...]}`.
- **`cookie-check.mjs`** — fetch URL, inspect `Set-Cookie` for Secure/HttpOnly/SameSite/Path/Domain. Output: array of `{name, attrs: {...}, findings: [...]}`.
- **`sri-check.mjs`** — scan HTML files (or fetched URL HTML) for external `<script src=...>` and `<link rel=stylesheet href=...>` missing `integrity` attribute. Output: array of `{tag, src, has_integrity: bool, has_crossorigin: bool}`.
- **`redirect-check.mjs`** — taint grep: source = `req.query.*`, `req.body.*`, `req.params.*` (and equivalent Django/Flask/FastAPI/Rails patterns); sink = `res.redirect(...)`, `HttpResponseRedirect(...)`, `redirect(...)`, etc. Output: array of `{file, line, source, sink, snippet}`.
- **`dep-audit.mjs`** — wraps `npm audit --json`, `yarn audit --json`, `pip-audit --format json`, `bundle audit --format json`. Detects which tool to use from `stack-detect`. Pass-through findings. Output: `{tool, findings: [...]}`.
- **`taint-grep.mjs`** — generic source→sink grep. Sources: `req.body|req.query|req.params|request.GET|request.POST|params[]|form[]`. Sinks: `query|execute|exec|eval|innerHTML|dangerouslySetInnerHTML|render`. Window: 10 lines. Output: array of `{file, sourceLine, sinkLine, snippet}`.
- **`ban-check.mjs`** — compiles patterns from `SECURITY.bans.json` (read via relative path from script location), greps the target codebase. Output: array of `{id, file, line, severity, message, snippet}`.
- **`probe-auth.mjs`** — the critical safety script. Takes a URL. Reads `.supersecure/authorized-targets.txt` from cwd. Checks: file exists? Lines contain exact origin match? File mtime within 30 days? Output: `{authorized: bool, reason: "missing-file|stale-file|origin-not-listed|bad-url|ok", origin, expires_in_days}`. Origin normalization: lowercase scheme + host + port (omit default ports), no path.
- **`pin.mjs`** — `pin <command>` / `unpin <command>`. Reads `shared/contracts/commands.json` to validate the command. Creates `/<command>` slash shortcuts in each harness dir present in cwd (`.claude/commands/`, `.cursor/commands/`, etc.). Output: `{action, command, harnesses: [...], result: "ok|error"}`.

#### `scripts/README.md`

Documents each script's CLI: usage, JSON output schema (one fenced JSON block per script), exit codes.

#### `.supersecure/authorized-targets.txt.example`

```
# One origin per line. Scheme + host (+ port if non-default).
# Wildcards and paths are NOT supported.
# Refresh this file at least every 30 days (mtime check).
https://my-staging.example.com
https://my-prod.example.com
```

### Definition of done

- All 14 scripts exist, run without crashing on a smoke target, emit valid JSON.
- `ban-check.mjs` compiles patterns from `SECURITY.bans.json` and finds at least one hit when run against a fixture (e.g., a temp file with `eval("test")`).
- `probe-auth.mjs` correctly rejects: missing file, stale file (touch mtime to 31 days ago), origin-not-listed.
- `scripts/README.md` documents every script.
- Update your status file to **done** when finished.

---

## Agent 5 — `qa`

### Mission

Write the 3 sub-agent prompts, 4 worked examples, run install.sh, validate everything, sanity-check the cross-references.

### Files owned

```
skill/agents/code-audit-agent.md
skill/agents/threat-model-agent.md
skill/agents/triage-agent.md
examples/express-hardening.md
examples/nextjs-csp.md
examples/fastapi-auth.md
examples/static-site-headers.md
```

### Specifics

- **Wait for architect, docs_1, docs_2, backend to all signal done.**
- **Sub-agent prompts** (`skill/agents/*.md`) — each one is a focused prompt for a Claude sub-agent invocation. Each follows this shape: persona one-liner → setup gates → step-by-step procedure for the verb → output format. Match impeccable's `agents/*.md` style if you can read its installed copy at `~/.claude/skills/impeccable/agents/`.
- **Worked examples** (`examples/*.md`) — each shows a realistic small codebase before/after a hardening pass. Express + Next.js + FastAPI + static site. Each example: 1-paragraph context → "before" snippet with 3-5 issues → invocation of the relevant `supersecure` command → "after" snippet with fixes → severity table.
- **Validation pass**:
  1. Run `bash install.sh` from the repo root. Confirm `~/.claude/skills/supersecure` is a symlink pointing at `skill/`.
  2. Validate `skill/SKILL.md` frontmatter: `node -e "const fs=require('fs');const m=fs.readFileSync('skill/SKILL.md','utf8').match(/^---\n([\s\S]*?)\n---/);if(!m)process.exit(1);const yaml=require('node:yaml')||null;console.log(m?'OK':'FAIL')"` — or use `python3 -c "import yaml;print(yaml.safe_load(open('skill/SKILL.md').read().split('---')[1]))"` if yaml CLI not present.
  3. Smoke each script: `node skill/scripts/context.mjs .`, `node skill/scripts/secret-scan.mjs .`, `node skill/scripts/csp-eval.mjs "default-src 'self'; script-src 'unsafe-inline'"`, `node skill/scripts/probe-auth.mjs https://notmine.example.com` (expects `authorized: false`).
  4. Cross-check: every verb in `command-metadata.json` points to a `reference/*.md` that exists. Every `reference/*.md` has the 6 template sections.
  5. Cross-check ban list: every entry in `SECURITY.bans.json` is mentioned somewhere in a `reference/*.md` (via the `related` field).
- Report each check pass/fail in a final status message. If anything fails, send `supercode tell <agent>` requests; do NOT fix it yourself.

### Definition of done

- 3 agent prompts + 4 examples written.
- All 5 validation checks pass.
- Final status message lists every check + result.
- Update your status file to **done** when finished.
