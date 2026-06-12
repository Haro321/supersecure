# supersecure — Security Reference

This document is the **single source of truth** for the supersecure skill's vulnerability taxonomy, severity ladder, audit rubric, and ban list. Every other file in the project cites this one. If something here conflicts with `skill/SKILL.md` or a `skill/reference/*.md`, this file wins and the other file is the bug.

The companion `SECURITY.bans.json` is the machine-readable mirror of the ban-list section; `skill/scripts/ban-check.mjs` consumes it directly.

## Vulnerability taxonomy

We organize findings into eight families. Every issue surfaced by the skill maps to exactly one family — that determines which `reference/*.md` owns the remediation guidance.

| Family | What's in it | Owning ref |
|---|---|---|
| **Auth & session** | Login flows, password storage, MFA, JWT, OAuth, session cookies, account recovery, IDOR, RBAC/ABAC mistakes | `reference/auth.md`, `reference/jwt.md`, `reference/oauth.md` |
| **Input → sink injection** | XSS, SQL/NoSQL/command/template/LDAP injection, XXE, insecure deserialization, prototype pollution, SSRF, open redirect, file-path traversal | `reference/xss.md`, `reference/injection.md`, `reference/ssrf.md`, `reference/upload.md` |
| **Cross-origin / browser policy** | CORS, CSP, COOP/COEP, framing (X-Frame-Options), Referrer-Policy, Permissions-Policy, Set-Cookie attributes | `reference/cors.md`, `reference/csp.md`, `reference/headers.md`, `reference/cookies.md` |
| **Transport** | TLS configuration, HSTS, HTTPS redirect, certificate verification on outbound calls | `reference/tls.md` |
| **Cryptography** | Hash choice, KDF parameters, randomness source, key management, mode-of-operation, constant-time compare, signing | `reference/crypto.md` |
| **Secrets & supply chain** | Hardcoded keys, `.env` in git, transitive vulns, missing SRI, malicious dependencies, third-party JS, NPM typosquats | `reference/secrets.md`, `reference/deps.md`, `reference/supply-chain.md` |
| **Operations** | Rate limiting, logging hygiene, audit trail, observability, privacy (PII handling, retention), infra exposure | `reference/rate-limit.md`, `reference/logging.md`, `reference/privacy.md`, `reference/infra.md` |
| **API & client surfaces** | REST/GraphQL hardening, mobile client trust, CSRF on state-changing endpoints, file uploads | `reference/api.md`, `reference/mobile.md`, `reference/csrf.md`, `reference/upload.md` |

The OWASP Top 10 (2021) plus the OWASP API Top 10 (2023) plus the OWASP LLM Top 10 are all covered by one of the eight families above — we don't track them as a separate axis because the same finding maps cleanly: e.g. "A03 — Injection" lives in `reference/injection.md`; "API4 — Unrestricted Resource Consumption" lives in `reference/rate-limit.md`.

## Severity ladder

Verbatim from `.supercode/CONTRACTS.md §1`. Every `reference/*.md`'s "Severity criteria" section must cite this ladder by tier name and never redefine it.

| Tier | Criteria |
|---|---|
| **P0** | Unauthenticated remote code execution; auth bypass; pre-auth IDOR / mass data exfil; cryptographic key or production secret in public repo; full account takeover via single request. **Drop everything; fix today.** |
| **P1** | Authenticated RCE; authenticated IDOR; XSS in auth/admin surface; CSRF on state-changing endpoint without protection; SQLi behind auth; missing HSTS on HTTPS-only site. **Fix this sprint.** |
| **P2** | Authenticated reflected XSS in low-traffic surface; weak hash on non-secret values; missing rate limits on non-auth endpoints; permissive CORS w/o credentials; mixed content warnings; missing `X-Content-Type-Options`. **Fix next sprint.** |
| **P3** | Hardening gaps that don't currently enable attacks: missing `Referrer-Policy`, missing `Permissions-Policy`, verbose error messages without sensitive content, outdated but non-vulnerable dep versions. **Track; fix opportunistically.** |

**Rules of thumb when classifying:**
- **Pre-auth vs authenticated** is the strongest knob. Pre-auth always promotes one tier; admin-only sometimes demotes one.
- **Mass impact vs single-user** is the second knob. A bug that exposes one user's data is one tier below the same bug that exposes everyone's.
- **Already-exploited or trivially-PoC'd** stays at the upper tier; a theoretical chain that needs three other holes can drop one.
- **Hardening gaps** (a missing header on a site whose attacks the header would block aren't currently happening) live at P3 unless they enable a present attack.
- **Don't FUD; don't minimize.** If a P2 has a credible path to P1 escalation, name the chain; don't quietly upgrade. If a P0 only applies on a misconfigured deploy, say so.

## Audit rubric

Verbatim from `.supercode/CONTRACTS.md §2`. `reference/audit.md` uses this rubric verbatim.

| Dimension | What's measured |
|---|---|
| **Surface** | Auth flow, input-handling surface, secrets exposure |
| **Defense** | Security headers, input validation, output encoding, rate limits |
| **Crypto** | TLS config, password hashing, randomness, key management |
| **Operations** | Logging, monitoring, audit trail, incident response readiness |
| **Supply chain** | Direct deps, transitive deps, third-party JS, SRI |

**Scoring (per dimension, 0–4):**

- **0** — absent. No controls at all. Eg, secrets in source; no rate limit; no hashing; no logging.
- **1** — minimal. A few controls, many obvious gaps. Eg, HTTPS but no HSTS, bcrypt but cost factor 4, one log line per request.
- **2** — partial. Most basics covered, notable gaps remaining. Eg, helmet defaults but no CSP, audit log but no retention policy, npm audit run but findings ignored.
- **3** — strong. Industry standard, minor gaps. Eg, full header set + tuned CSP, parameterized queries everywhere, JWT with whitelisted algorithms.
- **4** — exceptional. Defense in depth, multiple overlapping controls. Eg, strict CSP + Trusted Types + SRI; argon2id + per-user rate limit + step-up MFA on sensitive actions; deps audited weekly with SBOM.

**Overall posture** (sum across 5 dimensions, max 20):

| Score | Band |
|---|---|
| 0–4 | **Critical** — fundamental issues; treat as pre-production until remediated. |
| 5–9 | **Weak** — common gaps; do not deploy with sensitive data until addressed. |
| 10–14 | **Adequate** — covers the basics; significant work to reach strong. |
| 15–18 | **Strong** — production-ready for most contexts; track residual gaps. |
| 19–20 | **Exceptional** — defense in depth; rare in practice. |

## Ban list

These are patterns that should not appear in shipping web code. `skill/scripts/ban-check.mjs` compiles its regexes directly from `SECURITY.bans.json`, the machine-readable mirror of this table. **The list and the JSON file must stay in sync — that is the architect's responsibility.**

A `related` column points at the canonical remediation doc.

| ID | Pattern (regex) | Why banned | Severity | Related |
|---|---|---|---|---|
| `no-eval` | `\beval\s*\(` | Dynamic code execution from user input is RCE | P1 | [injection.md](skill/reference/injection.md) |
| `no-function-constructor` | `\bnew\s+Function\s*\(` | eval() with different syntax | P1 | [injection.md](skill/reference/injection.md) |
| `no-settimeout-string` | `\bset(Timeout\|Interval)\s*\(\s*['"\`]` | setTimeout(string) routes through eval | P1 | [injection.md](skill/reference/injection.md) |
| `no-document-write` | `\bdocument\.write(?:ln)?\s*\(` | XSS sink that writes raw HTML | P1 | [xss.md](skill/reference/xss.md) |
| `no-innerhtml-assignment` | `\.(inner\|outer)HTML\s*=` | Canonical XSS sink | P1 | [xss.md](skill/reference/xss.md) |
| `no-dangerously-set-inner-html` | `dangerouslySetInnerHTML\s*=` | React's opt-out from XSS protection | P1 | [xss.md](skill/reference/xss.md) |
| `no-vue-v-html` | `v-html\s*=` | Vue's raw-HTML directive | P1 | [xss.md](skill/reference/xss.md) |
| `no-django-mark-safe` | `\bmark_safe\s*\(` | Django opt-out from autoescape | P1 | [xss.md](skill/reference/xss.md) |
| `no-jinja-autoescape-off` | `autoescape\s*=\s*False` | Jinja2 renders raw HTML when off | P1 | [xss.md](skill/reference/xss.md) |
| `no-shell-true-with-template` | `shell\s*=\s*True[^)]*\$\{` etc | Command injection via spawned shell | P0 | [injection.md](skill/reference/injection.md) |
| `no-math-random-for-secrets` | `Math\.random.*?(token\|secret\|...)` | Non-CSPRNG used for security-critical values | P1 | [crypto.md](skill/reference/crypto.md) |
| `no-md5-password` | `(md5\|sha1)\s*\([^)]*(password\|...)` | Fast, broken hashes used for passwords | P1 | [crypto.md](skill/reference/crypto.md) |
| `no-createcipher-deprecated` | `crypto\.createCipher\s*\(` | Insecure KDF; use createCipheriv + GCM | P1 | [crypto.md](skill/reference/crypto.md) |
| `no-ecb-mode` | `aes-\d+-ecb` etc | ECB leaks plaintext patterns | P1 | [crypto.md](skill/reference/crypto.md) |
| `no-jwt-none-alg` | `alg.*['"]none['"]` | Forgeable tokens | P0 | [jwt.md](skill/reference/jwt.md) |
| `no-jwt-verify-without-algorithms` | `jwt\.verify\(...)` without `algorithms:` | Algorithm confusion attack surface | P0 | [jwt.md](skill/reference/jwt.md) |
| `no-sql-template-literal` | `query(\`...${...}\`)` | SQLi | P0 | [injection.md](skill/reference/injection.md) |
| `no-cors-wildcard-with-credentials` | `ACAO:\*` + `ACAC:true` | Hands every site the user's session | P0 | [cors.md](skill/reference/cors.md) |
| `no-cors-origin-true` | `cors({origin: true})` | Reflects Origin header | P1 | [cors.md](skill/reference/cors.md) |
| `no-csrf-disabled-django` | `@csrf_exempt` | CSRF hole on cookie-auth endpoints | P1 | [csrf.md](skill/reference/csrf.md) |
| `no-csrf-disabled-rails` | `skip_before_action :verify_authenticity_token` | CSRF hole on cookie-auth controllers | P1 | [csrf.md](skill/reference/csrf.md) |
| `no-spring-disable-csrf` | `csrf().disable()` | CSRF hole on Spring session auth | P1 | [csrf.md](skill/reference/csrf.md) |
| `no-dangerously-allow-browser` | `dangerouslyAllowBrowser: true` | API key shipped in client bundle | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-next-public-secret` | `NEXT_PUBLIC_*SECRET\|KEY\|TOKEN` | Inlined into client bundle | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-vite-env-secret` | `VITE_*SECRET\|PRIVATE_KEY` | Inlined into client bundle | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-reject-unauthorized-false` | `rejectUnauthorized: false` | Disables TLS verification | P0 | [tls.md](skill/reference/tls.md) |
| `no-node-tls-reject-unauthorized-env` | `NODE_TLS_REJECT_UNAUTHORIZED=0` | Disables TLS verification process-wide | P0 | [tls.md](skill/reference/tls.md) |
| `no-python-verify-false` | `requests/httpx/urllib3 verify=False` | Disables TLS verification | P0 | [tls.md](skill/reference/tls.md) |
| `no-insecure-cookie-session` | `secure: false`/`httpOnly: false` | Session hijack vector | P1 | [cookies.md](skill/reference/cookies.md) |
| `no-samesite-none-without-secure` | `SameSite=None` without `Secure` | Browser rejects + signals misuse | P2 | [cookies.md](skill/reference/cookies.md) |
| `no-csp-unsafe-inline` | `CSP ... 'unsafe-inline'` | Defeats CSP for XSS | P1 | [csp.md](skill/reference/csp.md) |
| `no-csp-unsafe-eval` | `CSP ... 'unsafe-eval'` | Re-permits eval | P1 | [csp.md](skill/reference/csp.md) |
| `no-pickle-loads-user-input` | `pickle\.loads?\(` | RCE on untrusted input | P0 | [injection.md](skill/reference/injection.md) |
| `no-yaml-unsafe-load` | `yaml.load/unsafe_load/full_load` | RCE on untrusted YAML | P0 | [injection.md](skill/reference/injection.md) |
| `no-jackson-default-typing` | `enableDefaultTyping()` | Jackson polymorphic-typing RCE | P0 | [injection.md](skill/reference/injection.md) |
| `no-open-redirect-pattern` | `res.redirect(req.query…)` | Open redirect → phishing + OAuth | P2 | [ssrf.md](skill/reference/ssrf.md) |
| `no-fetch-user-url` | `fetch(req.query…)` etc | SSRF to internal services | P1 | [ssrf.md](skill/reference/ssrf.md) |
| `no-path-join-with-input` | `path.join(base, req.query…)` | Path traversal | P1 | [upload.md](skill/reference/upload.md) |
| `no-prototype-pollution-merge` | `_.merge({}, req.body)` | Prototype pollution | P1 | [injection.md](skill/reference/injection.md) |
| `no-secret-in-console-log` | `console.log(...password/token...)` | Secrets in logs | P2 | [logging.md](skill/reference/logging.md) |
| `no-hardcoded-secret-aws` | `AKIA[0-9A-Z]{16}` | AWS access key in source | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-hardcoded-private-key` | `-----BEGIN ... PRIVATE KEY-----` | Private key in source | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-hardcoded-github-token` | `gh[pousr]_[A-Za-z0-9]{36,}` | GitHub PAT in source | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-hardcoded-slack-token` | `xox[abprs]-...` | Slack token in source | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-hardcoded-stripe-secret` | `sk_live_...` | Stripe secret key in source | P0 | [secrets.md](skill/reference/secrets.md) |
| `no-string-equality-on-secret` | `==(req.body...token/signature)` | Timing attack on secret compare | P2 | [crypto.md](skill/reference/crypto.md) |
| `no-flask-debug-true` | `app.run(debug=True)` | Werkzeug debugger = RCE console | P0 | [infra.md](skill/reference/infra.md) |
| `no-django-debug-true-prod` | `DEBUG = True` | Stack traces + settings leaked | P2 | [infra.md](skill/reference/infra.md) |
| `no-permissive-cors-anywhere` | `ACAO: *` | Permissive CORS w/o cred — context-dependent | P2 | [cors.md](skill/reference/cors.md) |
| `no-require-user-input` | `require(req.query…)` | LFI / arbitrary code execution | P0 | [injection.md](skill/reference/injection.md) |
| `no-sri-missing-cross-origin-script` | `<script src=https://...>` without `integrity=` | CDN compromise = page takeover | P2 | [supply-chain.md](skill/reference/supply-chain.md) |
| `no-redos-email-regex` | `(.+)+`, `(.*)+`, `([^\s]+)+` | Catastrophic-backtracking ReDoS | P2 | [rate-limit.md](skill/reference/rate-limit.md) |

For exact regex strings, see `SECURITY.bans.json`. If you need to add an entry: update both files together, then update any `reference/*.md` that cites it.

## Canonical remediation index

Every reference doc owns one slice of the remediation surface. When a finding is reported, route to the corresponding doc; don't restate remediation in the audit report.

### Entry / workflow
- [`reference/init.md`](skill/reference/init.md) — first-run setup; threat-model bootstrap; authorized-targets file
- [`reference/audit.md`](skill/reference/audit.md) — full scored audit (5 × 0–4 rubric)
- [`reference/review.md`](skill/reference/review.md) — lighter targeted review of a diff or a single file
- [`reference/harden.md`](skill/reference/harden.md) — apply hardening playbook to a given finding
- [`reference/triage.md`](skill/reference/triage.md) — reported-vuln triage: severity → blast radius → containment
- [`reference/threat-model.md`](skill/reference/threat-model.md) — STRIDE walkthrough; trust boundaries; DFD
- [`reference/incident.md`](skill/reference/incident.md) — live-incident response; forensics hints; comms
- [`reference/probe.md`](skill/reference/probe.md) — live URL probe with authorization gating

### Network / transport
- [`reference/headers.md`](skill/reference/headers.md) — HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- [`reference/csp.md`](skill/reference/csp.md) — Content-Security-Policy directives, nonces, strict-dynamic
- [`reference/cors.md`](skill/reference/cors.md) — Access-Control-* headers; origin reflection traps
- [`reference/cookies.md`](skill/reference/cookies.md) — Secure / HttpOnly / SameSite / Path / Domain
- [`reference/tls.md`](skill/reference/tls.md) — TLS version, cipher suites, HSTS preload, outbound cert verify

### Auth
- [`reference/auth.md`](skill/reference/auth.md) — passwords, sessions, authorization (RBAC/ABAC), IDOR, MFA
- [`reference/jwt.md`](skill/reference/jwt.md) — algorithm pinning, key rotation, exp/nbf/iss/aud validation
- [`reference/oauth.md`](skill/reference/oauth.md) — PKCE, state, redirect-URI validation, token storage

### Vulnerabilities
- [`reference/xss.md`](skill/reference/xss.md) — stored, reflected, DOM; input validation; output encoding
- [`reference/csrf.md`](skill/reference/csrf.md) — token validation; SameSite; double-submit
- [`reference/injection.md`](skill/reference/injection.md) — SQL/NoSQL/cmd/template/LDAP + XXE + deserialization
- [`reference/ssrf.md`](skill/reference/ssrf.md) — outbound URL allowlists; metadata endpoint protection; open redirect
- [`reference/upload.md`](skill/reference/upload.md) — MIME validation; size limits; storage isolation; path traversal

### Hygiene
- [`reference/crypto.md`](skill/reference/crypto.md) — hash choice, KDF, randomness, key management, constant-time
- [`reference/secrets.md`](skill/reference/secrets.md) — secret scanning, rotation, secret managers
- [`reference/deps.md`](skill/reference/deps.md) — `npm audit`, `pip-audit`, lockfiles
- [`reference/supply-chain.md`](skill/reference/supply-chain.md) — SRI, third-party JS, SBOM, npm typosquats

### Operations
- [`reference/rate-limit.md`](skill/reference/rate-limit.md) — auth endpoints, account enumeration, ReDoS
- [`reference/logging.md`](skill/reference/logging.md) — what to log; what NEVER to log; retention
- [`reference/privacy.md`](skill/reference/privacy.md) — PII handling, GDPR/CCPA signals, retention
- [`reference/infra.md`](skill/reference/infra.md) — container hardening, k8s basics, debug-mode bans
- [`reference/api.md`](skill/reference/api.md) — REST/GraphQL hardening; pagination; mass assignment
- [`reference/mobile.md`](skill/reference/mobile.md) — mobile-API trust; cert pinning callers
- [`reference/stacks.md`](skill/reference/stacks.md) — quick-reference per supported stack
- [`reference/codex.md`](skill/reference/codex.md) — LLM-emitted dangerous patterns to refuse generating

## Out of scope

These are real concerns the skill **does not** cover in v0.1:

- **Active exploitation, fuzzing, payload-bearing pentesting.** Use Burp, ZAP, or Nuclei under written authorization.
- **Automated remediation patching.** The skill recommends fixes; it does not edit the user's code without explicit instruction.
- **Compliance certification.** GDPR / PCI / HIPAA / SOC2 signals appear in `privacy.md` but the skill never claims to certify.
- **Cloud IaC deep dives.** `infra.md` covers container / k8s basics; full Terraform / CloudFormation audit is a separate skill.
- **Mobile binary reverse engineering.** `mobile.md` covers the API client side; binary teardown is out of scope.
- **Cryptographic protocol design review.** If the project rolls a new protocol, escalate to a specialist; the skill won't bless it.

## References

- OWASP Top 10 (2021) — <https://owasp.org/Top10/>
- OWASP API Security Top 10 (2023) — <https://owasp.org/API-Security/editions/2023/en/0x11-t10/>
- OWASP ASVS — <https://owasp.org/www-project-application-security-verification-standard/>
- OWASP Cheat Sheet Series — <https://cheatsheetseries.owasp.org/>
- NIST SP 800-63B (Digital Identity Guidelines) — <https://pages.nist.gov/800-63-3/sp800-63b.html>
- CWE/SANS Top 25 — <https://cwe.mitre.org/top25/>
- Mozilla Web Security Guidelines — <https://infosec.mozilla.org/guidelines/web_security>

## License

MIT. See `README.md`.
