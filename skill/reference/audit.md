# Audit

Run a comprehensive scored security audit of the project. Don't fix issues; document them with severity tags and route them to the matching `harden` workflow. The result is a 5-dimension × 0–4 rubric score plus a tagged finding list.

## What it is

A full structured pass over the codebase scoring five dimensions and tagging individual findings P0–P3. Slower than `review` (which targets a single file or diff) — use `audit` for a "where do we stand?" report.

## How it fails

When the audit shape is wrong, the report is misleading:

1. **Checklist mode.** The auditor walks an OWASP top-10 list and reports presence/absence with no regard for the surface. A static blog gets graded for "missing CSRF protection" — content-free. Score against the threat model, not against the global checklist.
2. **Severity inflation.** Everything tagged P1 because the auditor wants the report to look serious. P1 means "fix this sprint." If you tag everything P1, the user can't sequence the work.
3. **No verification.** The auditor reads `package.json` and says "you're on `axios@0.27`, CVE-2023-xxxx." Without checking that the vulnerable code path is actually used. A CVE that doesn't apply is noise, not a finding.
4. **No positive findings.** Real audits note what's working — that's how a team learns what to keep. An audit with only red flags reads as a fishing expedition.

## How to detect

Static (source review):
- Run `node .claude/skills/supersecure/scripts/context.mjs .` first — confirm the threat model exists.
- Run `node .claude/skills/supersecure/scripts/ban-check.mjs .` — pulls every `SECURITY.bans.json` pattern hit.
- Run `node .claude/skills/supersecure/scripts/secret-scan.mjs .` — surfaces hardcoded credentials.
- Run `node .claude/skills/supersecure/scripts/dep-audit.mjs` — dispatches to npm/pip/bundle audit based on detected stack.
- Run `node .claude/skills/supersecure/scripts/taint-grep.mjs .` — generic source→sink scan.

Live: optional, only if the user has set `.supersecure/authorized-targets.txt`. Then `node .claude/skills/supersecure/scripts/headers-check.mjs <url>`, `csp-eval.mjs`, `cors-eval.mjs`, `cookie-check.mjs`.

## How to fix

(Audit doesn't fix — it scores and reports. The "fix" of an audit is to run the audit correctly. Each individual finding gets handed off to `/supersecure harden <finding>`.)

### Step 1: Confirm setup

- Threat model present (`.supersecure/threatmodel.md` exists; otherwise stop, route to `init`).
- Stack detected (`context.mjs` output names a framework).

### Step 2: Run static checks

Run all scripts listed under "How to detect → Static." Aggregate the JSON outputs by family. Don't surface raw script output to the user — synthesize.

### Step 3: Score five dimensions (verbatim from `SECURITY.md`)

Each dimension is scored 0–4 by the criteria in [`SECURITY.md`'s audit rubric](../../SECURITY.md#audit-rubric).

#### Dimension 1: Surface

Auth flow, input-handling surface, secrets exposure. Look for:

- Login / signup / password-reset / MFA enrollment flows.
- Every route that takes user input. Tag each as authenticated / unauthenticated.
- Secret scan results (hardcoded keys, `.env` in git, secrets in config files).
- Account recovery flow — is it the weakest link?

#### Dimension 2: Defense

Security headers, input validation, output encoding, rate limits. Look for:

- Helmet (or equivalent) configured? CSP? HSTS? Frame-Options?
- Validation library used consistently? (Zod, Pydantic, ActiveModel::Validations, Hibernate Validator.)
- Output encoding — autoescape on by default? `mark_safe` / `dangerouslySetInnerHTML` / `v-html` usage?
- Rate limits on auth + signup + password-reset.

#### Dimension 3: Crypto

TLS config, password hashing, randomness, key management. Look for:

- TLS — version pinned to 1.2+; cert auto-renewal; HSTS with includeSubDomains and preload.
- Password hashing — argon2id / bcrypt with cost ≥10 / scrypt. NOT md5, sha1, sha256-direct.
- Randomness — `crypto.randomBytes`, `secrets.token_*`, `SecureRandom`. NOT `Math.random` for security-relevant values.
- Key management — env vars or secret manager (Vault, AWS Secrets Manager, KMS). NOT hardcoded.

#### Dimension 4: Operations

Logging, monitoring, audit trail, incident response readiness. Look for:

- Structured logs? Centralized log sink? Retention?
- Audit log for sensitive actions (login, role grant, data export, deletion)?
- Alerting on anomaly (failed-login bursts, 5xx spikes)?
- Runbook for "what do we do when X" — even informal?

#### Dimension 5: Supply chain

Direct deps, transitive deps, third-party JS, SRI. Look for:

- `npm audit` / `pip-audit` / `bundle audit` clean? Lockfile committed?
- Third-party `<script src=>` tags — `integrity=` and `crossorigin=` set?
- SBOM produced? Pinning policy (renovate, dependabot)?

### Step 4: Map findings to severity

For each issue, assign a tier from [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder). Cite the tier by name, don't redefine. Use the rules of thumb in that file:

- Pre-auth promotes one tier; admin-only sometimes demotes.
- Mass impact > single-user impact.
- Verified exploitable stays at the upper tier; theoretical chains can drop.

### Step 5: Generate the report

#### Posture summary

| Dimension | Score | Key finding |
|---|---|---|
| Surface | ? | [most critical or "—"] |
| Defense | ? | |
| Crypto | ? | |
| Operations | ? | |
| Supply chain | ? | |
| **Total** | **??/20** | **[Band]** |

Bands (from `SECURITY.md`): 0–4 Critical, 5–9 Weak, 10–14 Adequate, 15–18 Strong, 19–20 Exceptional.

#### Findings by severity

For each issue:

- **[P?] Title**
- **Location:** file path:line range
- **Family:** (one of the 8 in `SECURITY.md` taxonomy)
- **Impact:** what an attacker can do; under what auth state
- **Evidence:** the snippet (or the script output)
- **Recommended command:** `/supersecure harden <slug>` or a related verb (`xss`, `csrf`, `crypto`, ...)

Order: P0 first, then P1, P2, P3. If a dimension scored 0 or 1, lead its section with what's missing rather than what's wrong.

#### Positive findings

Note three or more things the project does well. This is not flattery — it tells the user what patterns to replicate.

#### Recommended actions

List, in priority order:

1. **[P?] `/supersecure <verb> <target>`** — one-sentence reason
2. **[P?] `/supersecure <verb> <target>`** — …

Conclude with: *"Re-run `/supersecure audit` after fixes to see the posture score change."*

## Worked example: scoring a small Express app

Hypothetical `acme-api` (Express, Postgres, JWT bearer auth, no admin surface).

**Findings static check turned up:**
- `jwt.verify(token, SECRET)` — no `algorithms:` pinned. (`no-jwt-verify-without-algorithms`, P0)
- `npm audit` reports 2 high-severity vulns in transitive deps. (P1)
- `helmet()` called but CSP not configured. (P2)
- One log line `console.log('User logged in', user.email, user.token)` — token leak. (P2)
- No rate limit on `/login`. (P1)
- `cors({ origin: true })` in dev branch; not in prod, but the toggle is `process.env.NODE_ENV === 'development'`. (P3 — verify)

**Scored:**

| Dimension | Score | Key finding |
|---|---|---|
| Surface | 2 | One auth flow, no admin surface, secrets via env |
| Defense | 2 | helmet on, no CSP, no rate limit on /login |
| Crypto | 1 | JWT verify with no algorithm pinning (P0) |
| Operations | 1 | Token leaked in console.log; no audit log |
| Supply chain | 2 | npm audit unclean; no SRI (no third-party JS, so N/A in spirit) |
| **Total** | **8/20** | **Weak** |

**Top recommendations:**

1. **[P0] `/supersecure jwt acme-api`** — pin verify to `algorithms: ['RS256']` or `['HS256']`. The current code lets attackers forge tokens by setting `alg:none` in the header.
2. **[P1] `/supersecure deps`** — upgrade the two flagged transitive deps. Confirm the affected code paths are actually invoked.
3. **[P1] `/supersecure rate-limit /login`** — apply `express-rate-limit` with a 5-per-minute window per IP, fail open on Redis outage.
4. **[P2] `/supersecure csp`** — replace `helmet()` defaults with explicit CSP for this site's resources.
5. **[P2] `/supersecure logging`** — audit every `console.log` for token/password/secret values; route through a logger that masks.

This is a Weak posture. Three sprints of focused work should get it to Adequate or Strong.

## Severity criteria

Findings produced by audit cite tiers from the [severity ladder in `SECURITY.md`](../../SECURITY.md#severity-ladder). The audit itself isn't tier-tagged — it's the report, not a finding.

Posture bands (0–4, 5–9, 10–14, 15–18, 19–20) come from the same source.

## References

- OWASP ASVS — <https://owasp.org/www-project-application-security-verification-standard/> (the closest existing public rubric)
- NIST CSF 2.0 — <https://www.nist.gov/cyberframework>
- CIS Benchmarks — <https://www.cisecurity.org/cis-benchmarks/>
- `SECURITY.md` — local, authoritative for our rubric
