# Probe

Passive live probing of a deployed URL — headers, CSP, CORS, cookies, TLS, info disclosure. **Strictly HEAD / GET / OPTIONS. Never POST/PUT/DELETE. Never with payloads.**

This workflow is **FILE-GATED**. The user must list the target origin in `.supersecure/authorized-targets.txt` (mtime within 30 days) before any HTTP request goes out. This is a non-negotiable safety mechanism.

## What it is

The live-verification companion to `audit`. After a static review surfaces "your CSP looks weak," `probe` confirms by fetching the actual response and parsing it. Live probing catches:

- Headers that differ between dev config and prod runtime (CDN strips them, load balancer adds them, framework default kicks in).
- CSP that's correct in source but report-only in prod.
- Cookies with wrong attributes (the framework set Secure but the LB stripped it on its hairpin).
- CORS behavior that depends on the exact `Origin:` header sent.
- TLS endpoint config (version, cipher list, HSTS) as the world sees it.

What it explicitly does **not** do:

- Send any payload designed to trigger a vulnerability.
- Brute-force endpoints, IDs, parameters.
- Bypass auth, scrape behind login.
- Active scanning (port scans, vuln scanners, fuzzers). Route to Nmap / Nuclei / ZAP / Burp under engagement authorization.

## How it fails

The failure modes specific to live probing:

1. **Probing without authorization.** Probing someone else's site (even passively, even just to count headers) without permission is anywhere from a TOS violation to a CFAA matter depending on jurisdiction. The file gate exists for exactly this reason. Don't get cute about it.
2. **Probing dev as a proxy for prod.** Dev environments often have laxer headers than prod (or vice versa). Probe the *exact* origin the user is asking about, not "close enough."
3. **One-shot probe.** Probing `/` and concluding "headers look fine" when the cookie attributes only ship on `/login`. Probe the endpoints that exercise the security surface (`/login`, `/api/sensitive`, `/admin`, `/uploads`).
4. **Probing through the wrong client.** `curl` / `node:https` / a browser may negotiate different TLS versions, send different `Accept` headers, get back different bodies. Note the client used.

## How to detect

This *is* the detection workflow for the live surface. Static checks (headers in source, CSP in `next.config.js`) are the priors; this verifies what the runtime actually serves.

Pre-flight gates:

```bash
# 1. Authorization gate — ALWAYS run before any HTTP request.
node .claude/skills/supersecure/scripts/probe-auth.mjs <url>
# Output shape: {"authorized": true|false, "reason": "...", "origin": "...", "expires_in_days": N|null}

# 2. If authorized: run topic-specific probes.
node .claude/skills/supersecure/scripts/headers-check.mjs <url>
node .claude/skills/supersecure/scripts/csp-eval.mjs <url>
node .claude/skills/supersecure/scripts/cors-eval.mjs <url>
node .claude/skills/supersecure/scripts/cookie-check.mjs <url>
node .claude/skills/supersecure/scripts/sri-check.mjs <url>
```

Refusal message (verbatim):

> *"I can't probe `<URL>` because `.supersecure/authorized-targets.txt` does not list that origin (or hasn't been refreshed in 30+ days). Create or update that file with the origin you own, then re-run."*

Use that exact wording. Don't soften it.

## How to fix

(Probe doesn't fix. It surfaces findings; the fixes go through `headers` / `csp` / `cors` / `cookies` / `tls` workflows.)

### Step 1: Authorization gate

Run `probe-auth.mjs`. If `authorized: false`, refuse with the message above. Stop.

Authorization is **per-origin** (scheme + host + non-default port). `https://example.com` does *not* authorize `https://api.example.com` or `http://example.com`. Each must be listed.

The file mtime check (30 days) is to prevent stale authorization: a target you owned 6 months ago may not be a target you own today.

### Step 2: Decide scope

Before probing, ask the user which surfaces to cover:

- Just the landing page (`/`)?
- The auth surface (`/login`, `/signup`, `/reset`)?
- The authenticated app (`/dashboard`, `/account`) — requires credentials, which complicates the probe; usually skipped in v0.1.
- The API (`/api/health`, `/api/v1/...`)?
- File serving (`/static/`, `/uploads/`)?

Probe the smallest set that exercises the relevant surfaces. Don't crawl.

### Step 3: Per-topic probes

Use the helper scripts. Each returns JSON; aggregate findings by family. Each script enforces **HEAD / GET / OPTIONS only**.

#### Headers (`headers-check.mjs`)

Checks: HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. Surfaces missing / weak / OK status per header.

#### CSP (`csp-eval.mjs`)

Parses the Content-Security-Policy header. Flags `unsafe-inline`, `unsafe-eval`, `data:` in script-src, wildcard sources, missing `default-src`, mixed `Content-Security-Policy-Report-Only` + `Content-Security-Policy`.

#### CORS (`cors-eval.mjs`)

Sends OPTIONS preflight and GET with varied `Origin:` headers (same-origin, `evil.com`, `null`, subdomain). Detects:
- Origin reflection (`ACAO` echoes the sent `Origin`).
- `ACAC: true` alongside permissive `ACAO`.
- Wildcard `ACAO` with credentialed methods.

#### Cookies (`cookie-check.mjs`)

Inspects `Set-Cookie` headers. Per cookie, reports `Secure` / `HttpOnly` / `SameSite` / `Path` / `Domain`. Flags missing security attributes.

#### TLS (`tls.md`, no helper script)

TLS configuration probing requires deeper machinery than we ship in v0.1. Route to `testssl.sh` or [Qualys SSL Labs](https://www.ssllabs.com/ssltest/) for full TLS audits. `probe` will surface the TLS version negotiated by `node:https` and the certificate chain summary as a starting point only.

### Step 4: Synthesize findings

Each script's JSON output already has a `findings` array. Aggregate them, tag tiers per `SECURITY.md`, route to the matching topic workflow:

- Header issue → `/supersecure headers <url>`
- CSP issue → `/supersecure csp <url>`
- CORS issue → `/supersecure cors <url>`
- Cookie issue → `/supersecure cookies <url>`
- TLS issue → `/supersecure tls <host>`

### Step 5: Note the client used

Include in the report:

- The probe client (`node:https`, version of Node, supersecure version).
- TLS version negotiated.
- Timestamp.
- The list of endpoints probed.

This lets a future probe of the same target compare apples to apples.

## Stack-specific notes

The probe is stack-agnostic at the wire level, but **where to fix** depends on the stack. Findings should link to the relevant section of `reference/headers.md` (or the topic doc).

**Express:** headers usually come from `helmet()` middleware. Look in the same file the user is running for the helmet config.

**Next.js:** headers come from `next.config.js` `async headers()` block, or from `middleware.ts` for dynamic per-route values, or from the host (Vercel/Netlify) config. Check all three.

**Django:** `SecurityMiddleware` + `csp` package (or `django-csp`). Settings under `SECURE_*` and `CSP_*`.

**FastAPI:** middleware or a Starlette `add_middleware(...)` call. `fastapi-security-headers` or hand-rolled.

**Rails:** `config.action_dispatch.default_headers` + `secure_headers` gem.

**Spring:** `HttpSecurity.headers()` configurator.

**Static site (Vercel / Netlify / Cloudflare Pages):** `vercel.json` `headers` array / Netlify `_headers` / Cloudflare `_headers`. The build pipeline applies them — not the framework.

## Severity criteria

Findings from `probe` cite the [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder). Live verification typically:

- **Confirms or refutes** a static finding (raises confidence; same tier).
- **Surfaces a runtime-only finding** the static review missed (e.g. CDN strips HSTS). Tier per the normal rules.

A probe that turns up zero findings does not mean the surface is secure — it means the *probed* surface didn't expose any header / CSP / CORS / cookie issues at the wire. The auth flow, the SQL layer, and everything behind login are out of scope for `probe`.

## References

- OWASP Web Security Testing Guide (passive section) — <https://owasp.org/www-project-web-security-testing-guide/>
- Mozilla Observatory — <https://observatory.mozilla.org/> (similar passive-probe spirit)
- securityheaders.com — <https://securityheaders.com/>
- Qualys SSL Labs (TLS deep dive) — <https://www.ssllabs.com/ssltest/>
- `.supercode/CONTRACTS.md` §7 (authorization-gating contract) — local
- `SECURITY.md` — local
