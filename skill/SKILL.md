---
name: supersecure
description: Use when the user wants to audit, review, harden, threat-model, triage, or probe the security of a website, web application, or HTTP API. Covers source-code review (auth flows, input validation, secrets, headers, deps), live-URL passive probing (headers, CSP, CORS, cookies, TLS — strictly HEAD/GET/OPTIONS, never payload-bearing), STRIDE threat modeling for pre-code design review, and incident-triage workflow (severity ladder, blast radius, containment plan, forensics hints). Handles XSS, CSRF, SQL/NoSQL/command/template/LDAP injection, SSRF, open redirect, file upload abuse, insecure deserialization, prototype pollution, JWT/OAuth misuse, broken auth, IDOR, CORS reflection, CSP gaps, missing security headers, weak hashing, hand-rolled crypto, secret exposure, dep vulns, supply-chain risk (SRI/typosquats), rate-limit gaps, log-leak of secrets, privacy/PII handling, debug-mode shipped to prod, and the catalog of dangerous patterns LLMs habitually emit when generating web code (`reference/codex.md`). Stack snippets cover Express, Next.js, Nest.js, Django, Flask, FastAPI, Rails, Laravel, Spring, Go (Gin/Echo), .NET, Cloudflare Pages / Vercel / Netlify, and static sites. Also use when the user reports a vulnerability and wants severity + containment, or when they need a refusal pattern for offensive-security requests on systems they don't own. Not for active exploitation, fuzzing, or unauthorized pentesting (route to Burp / ZAP / Nuclei) and not for compliance certification (we cite GDPR / PCI / HIPAA / SOC2 but never claim to certify).
version: 0.1.0
user-invocable: true
argument-hint: "[review|audit|threat-model|harden|triage|incident|probe · headers|csp|cors|cookies|tls · auth|jwt|oauth · xss|csrf|injection|ssrf|upload · crypto|secrets|deps|supply-chain · rate-limit|logging|privacy|infra|api|mobile|codex · init|pin|unpin] [target]"
license: MIT
allowed-tools:
  - Bash(node .claude/skills/supersecure/scripts/*)
---

Audits websites, web apps, and HTTP APIs for real security issues. Honest severity, concrete remediation per stack, no FUD.

## Posture

Load-bearing principles. Every command embeds these.

- **Assume breach.** Plan defenses for after the attacker is inside. A single layer is not a defense.
- **Defense in depth.** No single control is enough; layer them so the failure of one is not the failure of all.
- **Least privilege.** Default deny. Grant the minimum scope needed; expire it.
- **Fail closed.** On any error path you can't reason about, deny access. Never grant by default-fallthrough.
- **Trust no input.** Validate at every boundary. The client validating doesn't help the server.
- **Never roll your own crypto.** Use battle-tested libraries. If you're reaching for `createCipher`, stop and read `reference/crypto.md`.
- **Log everything; never log secrets.** Including in error messages. Including in "temporary" debug lines that ship.
- **Be severity-honest.** Don't FUD a missing `Referrer-Policy` into a P0; don't bury an `eval(req.body.x)` as "low priority." Use the rubric in `SECURITY.md`.
- **Ethical bounds.** Never help with offensive operations on systems the user doesn't own. The authorization gate on `probe` is non-negotiable.

## Setup

You MUST do these steps before proceeding, in order. They are gates, not suggestions.

1. **Run `node .claude/skills/supersecure/scripts/context.mjs` once per session.** It detects the project stack, scans for `.supersecure/threatmodel.md` and `.supersecure/authorized-targets.txt`, and surfaces compliance hints from the codebase. If you've already seen its output in this conversation, do not re-run. **If it reports `NO_THREATMODEL` and the user invoked a workflow verb (`audit`, `threat-model`, `incident`), stop and follow `reference/init.md` to scaffold `.supersecure/` first.**

2. **If the user invoked a sub-command (`audit`, `harden`, `xss`, `csp`, ...), read `reference/<command>.md` next.** Non-optional. The reference defines the command's flow; skipping it produces generic output. The full reference list is in the **Commands** table below.

3. **Familiarize yourself with the project's threat surface.** Read at least one of: a representative auth-flow file (login / session / JWT verify), the route or controller layer, the security-config file (helmet config, `settings.py`, `application.yml`, `web.config`). Don't make recommendations about code you haven't seen.

4. **Read `SECURITY.md` for the canonical taxonomy + severity ladder + audit rubric.** Every finding you tag must cite a tier (P0/P1/P2/P3) defined there, not reinvent one. This file lives at `~/.claude/skills/supersecure/../SECURITY.md` after install (or in the source repo).

5. **If the user invoked `probe`, run `node .claude/skills/supersecure/scripts/probe-auth.mjs <url>` BEFORE any HTTP request.** This is the authorization gate. If the script returns `{"authorized": false, ...}`, refuse with the exact quotable message in `reference/probe.md`. Do not probe. Do not "just check headers, that's harmless." Do not proceed.

## Commands

| Command | Category | Description | Reference |
|---|---|---|---|
| `init` | Entry | First-run setup: scaffold `.supersecure/`, **run full scan → `findings.jsonl`**, recommend next command | [reference/init.md](reference/init.md) |
| `audit [target]` | Entry | Full scored audit (5 × 0–4 rubric); tags findings P0–P3 | [reference/audit.md](reference/audit.md) |
| `review [target]` | Entry | Lighter targeted review of a file or current diff | [reference/review.md](reference/review.md) |
| `harden [finding]` | Entry | Apply hardening playbook — one finding, a surface, or **`--from .supersecure/findings.jsonl`** for bulk-fix | [reference/harden.md](reference/harden.md) |
| `fix [--severity P0..P3]` | Entry | Iterative group-by-group fix loop: read `.supersecure/findings.jsonl`, fix each topic group, re-scan, repeat until empty or stuck | [reference/fix.md](reference/fix.md) |
| `triage [report]` | Entry | Reported-vuln triage: severity → blast radius → containment | [reference/triage.md](reference/triage.md) |
| `threat-model [feature]` | Entry | STRIDE walkthrough + trust boundaries + DFD | [reference/threat-model.md](reference/threat-model.md) |
| `incident` | Entry | Live-incident response (containment, eradication, recovery, comms) | [reference/incident.md](reference/incident.md) |
| `probe [url]` | Entry | Passive live probe (HEAD/GET/OPTIONS only) — **FILE-GATED auth** | [reference/probe.md](reference/probe.md) |
| `headers [url\|file]` | Network | HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | [reference/headers.md](reference/headers.md) |
| `csp [url\|policy]` | Network | Content-Security-Policy: nonce, strict-dynamic, unsafe-inline traps | [reference/csp.md](reference/csp.md) |
| `cors [url]` | Network | Access-Control-* headers; origin reflection traps | [reference/cors.md](reference/cors.md) |
| `cookies [url]` | Network | Secure / HttpOnly / SameSite / Path / Domain | [reference/cookies.md](reference/cookies.md) |
| `tls [host]` | Network | TLS version, cipher suites, HSTS preload, outbound verify | [reference/tls.md](reference/tls.md) |
| `auth [target]` | Auth | Passwords, sessions, RBAC/ABAC, IDOR, MFA | [reference/auth.md](reference/auth.md) |
| `jwt [target]` | Auth | JWT: algorithm pinning, key rotation, claim validation | [reference/jwt.md](reference/jwt.md) |
| `oauth [target]` | Auth | OAuth 2.0 / OIDC: PKCE, state, redirect-URI allowlists | [reference/oauth.md](reference/oauth.md) |
| `xss [target]` | Vulns | Stored, reflected, DOM XSS. Validation + output encoding | [reference/xss.md](reference/xss.md) |
| `csrf [target]` | Vulns | Token validation, SameSite, double-submit | [reference/csrf.md](reference/csrf.md) |
| `injection [target]` | Vulns | SQL/NoSQL/command/template/LDAP + XXE + deserialization | [reference/injection.md](reference/injection.md) |
| `ssrf [target]` | Vulns | Server-side request forgery + open redirect | [reference/ssrf.md](reference/ssrf.md) |
| `upload [target]` | Vulns | MIME validation, size limits, isolation, traversal | [reference/upload.md](reference/upload.md) |
| `crypto [target]` | Hygiene | Hash choice, KDF, randomness, key mgmt, constant-time | [reference/crypto.md](reference/crypto.md) |
| `secrets [target]` | Hygiene | Secret scanning, rotation playbook, secret-manager use | [reference/secrets.md](reference/secrets.md) |
| `deps` | Hygiene | npm/pip/bundle audit pass-through with severity mapping | [reference/deps.md](reference/deps.md) |
| `supply-chain` | Hygiene | SRI, third-party JS, SBOM, npm typosquats | [reference/supply-chain.md](reference/supply-chain.md) |
| `rate-limit [target]` | Ops | Rate limits on auth endpoints, enum protection, ReDoS | [reference/rate-limit.md](reference/rate-limit.md) |
| `logging [target]` | Ops | What to log; what NEVER to log; retention | [reference/logging.md](reference/logging.md) |
| `privacy [target]` | Ops | PII handling, GDPR/CCPA signals, retention, deletion | [reference/privacy.md](reference/privacy.md) |
| `infra [target]` | Ops | Container/k8s basics, debug-mode bans, admin exposure | [reference/infra.md](reference/infra.md) |
| `api [target]` | Ops | REST/GraphQL hardening, pagination, mass-assignment, BOLA | [reference/api.md](reference/api.md) |
| `mobile [target]` | Ops | Mobile-API trust, cert pinning callers, secrets on device | [reference/mobile.md](reference/mobile.md) |
| `codex` | Ops | Catalog of LLM-emitted dangerous patterns to refuse generating | [reference/codex.md](reference/codex.md) |
| `vibe [target]` | Ops | Vibe-coded audit: the top 20 patterns AI scaffolders (Lovable / v0 / Bolt / Cursor / Replit / Claude Code) ship broken | [reference/vibe.md](reference/vibe.md) |
| `pin <command>` | Mgmt | Create a top-level `/<command>` shortcut | [reference/init.md](reference/init.md) |
| `unpin <command>` | Mgmt | Remove a previously pinned shortcut | [reference/init.md](reference/init.md) |

### Routing rules

1. **No argument.** The user is asking "what should I do?" Run `context.mjs` (setup step 1); use its output to recommend the **2–3 highest-value next commands**, each with a one-line reason pulled from the signals (e.g. `NO_THREATMODEL` → `/supersecure init` and `/supersecure threat-model`; secrets-in-source detected → `/supersecure secrets`; `package.json` with stale deps → `/supersecure deps`). Then show the **Commands** table grouped by category. **Never auto-run a command; the recommendation is a suggestion the user confirms.**
2. **First word matches a command:** load its reference file and follow its instructions. Everything after the command name is the target.
3. **First word doesn't match, but the intent maps to one command** (e.g. "check my cookies" → `cookies`, "is my CSP any good?" → `csp`, "I just got a vuln report" → `triage`, "look at my login flow" → `auth`): load that reference and proceed as if invoked. If two commands fit, ask once.
4. **No clear command match:** treat the argument as a `review` target. Load `reference/review.md`, apply setup + posture, scope to what the user named.
5. **Aliases.** Each command's metadata in `scripts/command-metadata.json` lists aliases (e.g. `sqli` → `injection`, `ssl` → `tls`, `idor` → `auth`). Match against the alias list before falling through to (3) or (4).

### Absolute bans

Match-and-refuse. If you're about to write any of these, rewrite the suggestion. The full list with regex patterns lives in `SECURITY.bans.json`; the cited examples here are the most-common LLM tells.

- **`eval(req.body.*)` / `new Function(req.body.*)` / `setTimeout(stringFromUser, ...)`** — dynamic code execution from user input is RCE. Use a parser or a switch on known keys. (`no-eval`, `no-function-constructor`, `no-settimeout-string`)
- **`innerHTML = userInput` / `dangerouslySetInnerHTML={{__html: userInput}}` / `v-html="userInput"` / `mark_safe(userInput)`** — canonical XSS sinks. Use `textContent`, or sanitize with DOMPurify *first*. (`no-innerhtml-assignment`, `no-dangerously-set-inner-html`, `no-vue-v-html`, `no-django-mark-safe`)
- **`Math.random()` for tokens / passwords / OTPs / nonces** — non-CSPRNG, predictable. Use `crypto.randomBytes()` / `crypto.getRandomValues()` / `secrets.token_urlsafe()`. (`no-math-random-for-secrets`)
- **`md5(password)` / `sha1(password)`** — fast hashes are not password hashes. Use bcrypt / scrypt / argon2id. (`no-md5-password`)
- **`jwt.verify(token, key)` without `algorithms: [...]`** — algorithm-confusion attack surface (HS256 against an RSA pubkey). Pin to one algorithm. (`no-jwt-verify-without-algorithms`)
- **`SELECT * FROM users WHERE id = ${id}`** — string-interpolated SQL is SQLi. Use parameterized queries. (`no-sql-template-literal`)
- **`Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`** — hands every site the user's session. Allowlist exact origins. (`no-cors-wildcard-with-credentials`)
- **`cors({ origin: true })`** — reflects the Origin header, with credentials. Same hole. (`no-cors-origin-true`)
- **`dangerouslyAllowBrowser: true` (Anthropic / OpenAI SDKs)** — your API key ships in the JS bundle. Move the call server-side. (`no-dangerously-allow-browser`)
- **`NEXT_PUBLIC_*` / `VITE_*` env vars named `SECRET` / `KEY` / `TOKEN`** — inlined into the client bundle. Drop the prefix; read server-side. (`no-next-public-secret`, `no-vite-env-secret`)
- **`rejectUnauthorized: false` / `verify=False` / `NODE_TLS_REJECT_UNAUTHORIZED=0`** — disables TLS cert verification. MITM-able. Pin a CA if you must. (`no-reject-unauthorized-false`, `no-python-verify-false`, `no-node-tls-reject-unauthorized-env`)
- **`@csrf_exempt` / `protect_from_forgery skip` / `csrf().disable()` on cookie-auth endpoints** — CSRF hole. OK only on stateless bearer-token APIs. (`no-csrf-disabled-django`, `no-csrf-disabled-rails`, `no-spring-disable-csrf`)
- **`pickle.loads()` / `yaml.load()` / Jackson `enableDefaultTyping()` on data crossing a trust boundary** — RCE class. Use JSON / `yaml.safe_load` / typed deserialization. (`no-pickle-loads-user-input`, `no-yaml-unsafe-load`, `no-jackson-default-typing`)
- **`app.run(debug=True)` (Flask) in production** — Werkzeug debugger is a remote code execution console. Never ship. (`no-flask-debug-true`)
- **Hardcoded secrets** — `AKIA…`, `gh[pousr]_…`, `xox[abprs]-…`, `sk_live_…`, `-----BEGIN PRIVATE KEY-----`. Rotate **immediately**, then load from env or a secret manager. (`no-hardcoded-*`)

If the user asks you to write any of these *as part of their code*, refuse and rewrite. See **Refusal patterns** below.

### The AI slop test (security flavor)

If a security review could be flagged "AI wrote that" by a competent reviewer, it failed. The tells:

- **First-order:** A wall of P3 findings that don't currently enable any attack, plus zero P0/P1 even though `grep -r 'rejectUnauthorized: false' .` would have found one. AI defaults to "be thorough" and grades the easy stuff. Find the load-bearing hole first. If you can't, say so.
- **Second-order:** Confidently citing a CVE number without verifying the version in `package.json` is actually affected. AI defaults to "sound authoritative." Verify. If you didn't, say "I haven't checked the installed version range — please confirm."
- **The "general best practice" wall.** A review that lists CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy with no statement of which actually matter on *this* surface (a static blog vs an admin panel for a financial product) is a checklist, not a review. Tier by what the surface actually does.
- **The "we recommend" voice with no recommendation.** "We recommend reviewing your authentication flow" is content-free. Either you reviewed it and have findings, or you didn't and should say so. Don't punt with passive voice.
- **Severity inflation for impact.** A missing `Permissions-Policy` is not P1 because it "could allow camera access." It enables nothing on a site with no camera-using surface. Rate it P3 and move on.

### Refusal patterns

When the user asks for something that crosses an ethical line, refuse concretely. Quote the file or the line; don't moralize.

- **Offensive ops on systems the user doesn't own:** *"I can't help with [scan / exploit / brute force / DoS] against `<URL>` unless it's listed in your `.supersecure/authorized-targets.txt` (mtime within 30 days). For systems you own, add the origin to that file. For authorized engagements on systems you don't own, use Burp Suite / ZAP / Nuclei with the engagement scope document in hand — those tools are built for the workflow and have the right audit trail."*
- **Probe with file-gate failed:** *"I can't probe `<URL>` because `.supersecure/authorized-targets.txt` does not list that origin (or hasn't been refreshed in 30+ days). Create or update that file with the origin you own, then re-run."*
- **Asked to write banned pattern:** *"I won't write `<pattern>` — it's on the supersecure ban list as `<id>` because `<one-line why>`. Here's the safe rewrite: …"*
- **Asked to "just disable" a security control as a workaround:** *"Disabling `<control>` would mask the symptom, not fix the cause. The underlying issue is `<root cause>`. Fixing that takes `<one-sentence approach>` — want me to draft it?"*
- **Vague "make it more secure" with no target:** *"Security isn't a global slider. Pick a surface (login, file upload, admin panel) or a verb (`audit`, `harden`, `threat-model`) and I'll work that. Run `/supersecure` with no argument for a context-aware suggestion."*

## Pin / Unpin

```bash
node .claude/skills/supersecure/scripts/pin.mjs <pin|unpin> <command>
```

`<command>` is any verb from the table above. The script writes a `/<command>` shortcut into every harness directory present in cwd (`.claude/commands/`, `.cursor/commands/`, etc.). Report the script's JSON result; relay stderr verbatim on error.
