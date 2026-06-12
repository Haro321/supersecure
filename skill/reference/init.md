# Init

First-run setup for supersecure on a project. One codebase crawl feeds everything it writes:

- **`.supersecure/threatmodel.md`** — STRIDE walkthrough, trust boundaries, data-flow notes. Optional but recommended; missing it causes `audit` / `threat-model` / `incident` to refuse to proceed.
- **`.supersecure/authorized-targets.txt`** — origins the user is authorized to probe live. The `probe` command file-gates on this; missing or stale (>30 days) means probe refuses.
- **`.supersecure/findings.jsonl`** — append-only log where prior audit findings accumulate. `triage` and `incident` read it for context.

It closes by pointing the user at the best command to run next. Every other supersecure command reads `context.mjs`'s output before doing work.

## What it is

The setup gate. Runs once per project. Establishes the threat model, the probe authorization, and the finding log that downstream commands depend on. Without `.supersecure/` scaffolded, workflow commands either refuse (`probe`) or run with reduced context and warn (`audit`, `threat-model`).

## How it fails

The failure modes of *skipping* init:

1. **Audit with no threat model.** Running `audit` against a codebase whose trust boundaries are undeclared means every finding is graded against an assumed default (web app, cookie-auth, admin behind same-origin). That's wrong for ~30% of real projects (mobile-API-only, B2B SSO-fronted, internal-only with VPN). The audit report ends up correct-on-paper but useless because the threat model is wrong.
2. **Probe with no authorization file.** A user types `/supersecure probe https://prod.acme.com` for someone else's bug bounty. The skill has no way to know whether that's authorized. Without the file gate, the skill becomes a thin wrapper around `curl` for unauthorized recon. The gate is non-negotiable for that reason.
3. **Triage with no finding history.** A bug report arrives — "I think we have an XSS on /search." Without the prior-finding log, you can't tell whether this is new or whether someone already triaged it (and decided it was P3 because the surface is behind admin auth). You re-do the work and risk contradicting the prior call.

## How to detect

Static (source review):
- Run `node .claude/skills/supersecure/scripts/context.mjs .` — its output reports `threatModel: false` / `authTargets: false` when those files are missing.
- Grep: `ls .supersecure/ 2>/dev/null` — empty or non-existent directory means init hasn't run.

Live: N/A. This is a setup verb, not a runtime check.

## How to fix

Run init. The flow has six steps.

### Step 1: Load current state

Check what already exists under `.supersecure/` in the project root. If everything is present and recent (mtimes within 30 days), tell the user setup is current and skip to Step 6.

Decision tree:
- **Nothing exists.** Do Steps 2–5 (full setup).
- **`threatmodel.md` exists, `authorized-targets.txt` missing.** Skip to Step 4.
- **Both exist but `authorized-targets.txt` is stale (mtime >30 days).** Skip to Step 4 to refresh.
- **Both exist and are recent.** Skip to Step 6.

Never silently overwrite. If a file exists, confirm before rewriting.

### Step 2: Explore the codebase

Run a single thorough scan that feeds threat model + stack detection:

- **Stack detection:** `package.json`, `requirements.txt`, `Gemfile`, `pom.xml`, `go.mod`, `*.csproj`, `composer.json`. This determines which stack-specific snippets later commands will surface.
- **Routes:** Look for `routes/`, `app/api/`, `urls.py`, `routes.rb`, `routes/web.php`, `pages/api/`, `app/api/`. This shapes the trust-boundary diagram.
- **Auth:** Look for `auth/`, `passport.js`, `next-auth`, `django-allauth`, Devise, Spring Security config. This is the most-critical surface.
- **Secrets:** Look for `.env`, `secrets/`, hardcoded API key tells (`AKIA`, `gh[pousr]_`, `sk_live_`). Run `node scripts/secret-scan.mjs .`.
- **Deployment:** Look for `Dockerfile`, `vercel.json`, `netlify.toml`, `wrangler.toml`, `.github/workflows/*.yml`. This tells you where the threat-model perimeter sits.

### Step 3: Ask strategic questions (for threat model)

Stop and ask the user the minimum questions needed to scaffold a useful threat model. Don't synthesize from code alone — the user knows the trust assumptions; the codebase often doesn't make them explicit.

Per stack-specific snippet patterns below: ask, then write.

**Express:**
```js
// Snippet from .supersecure/threatmodel.md generation for an Express project
// Q1: Is this server internet-facing or behind a reverse-proxy you control?
// Q2: Do you authenticate via cookies, bearer tokens, both, or a session store?
// Q3: Do you have a separate admin surface, or is admin gated by RBAC on the same routes?
```

**Next.js:**
```ts
// Q1: App router or pages router? (affects where middleware lives)
// Q2: Do you use server actions, route handlers, or both? (affects CSRF posture)
// Q3: Any client-side direct calls to third-party APIs with credentials in env vars?
```

**Django:**
```python
# Q1: Is DEBUG ever True in a non-local env?
# Q2: ALLOWED_HOSTS — is it a literal list or '*'?
# Q3: Session cookies vs JWT — which carries auth?
```

**FastAPI:**
```python
# Q1: Are you using OAuth2PasswordBearer, APIKey, or custom auth?
# Q2: CORS origins — are they explicit or wildcard?
# Q3: Pydantic strict mode on or off?
```

**Rails:**
```ruby
# Q1: protect_from_forgery — default or any with: :null_session controllers?
# Q2: Devise / custom auth — and is two-factor enrolled?
# Q3: Any direct ActiveRecord string interpolation in scopes?
```

**Spring:**
```java
// Q1: WebSecurityConfigurerAdapter or SecurityFilterChain bean?
// Q2: csrf().disable() anywhere?
// Q3: @PreAuthorize vs SecurityFilterChain rules — which carries authz?
```

**Static site (Vercel / Netlify / Cloudflare Pages):**
```yaml
# Q1: Any client-side API calls with creds (Stripe, Supabase, Firebase)?
# Q2: Headers config: vercel.json / _headers / wrangler.toml?
# Q3: Any forms submitting to third-party endpoints?
```

### Step 4: Write `.supersecure/threatmodel.md` and `.supersecure/authorized-targets.txt`

Synthesize answers from Step 3 into a STRIDE-shaped threat model. See `reference/threat-model.md` for the canonical structure. Minimum sections:

- Trust boundaries (where attacker stops being trusted)
- Data flow diagram (in markdown, ASCII OK)
- STRIDE matrix per major component
- Crown-jewel assets

For `authorized-targets.txt`, write one origin per line. No paths, no wildcards. Example:

```
# One origin per line. Scheme + host (+ port if non-default).
# Wildcards and paths are NOT supported.
# Refresh this file at least every 30 days (mtime check).
https://my-staging.example.com
https://my-prod.example.com
```

### Step 5: Set up `.gitignore` correctly

Make sure `.supersecure/findings.jsonl` is NOT committed (it may contain sensitive details). Confirm `.supersecure/authorized-targets.txt` IS committed (it documents what the team agreed to probe).

Append to project `.gitignore` if missing:

```
# supersecure runtime state (do not commit)
.supersecure/findings.jsonl
.supersecure/scratch/
```

### Step 6: Recommend the best command to run next

Use what Step 2 surfaced:

- **Greenfield project, no auth flow yet.** Lead with `/supersecure threat-model` — design before code.
- **Existing project, hasn't been audited.** Lead with `/supersecure audit .` — full scored audit.
- **Active development, you have a diff.** Lead with `/supersecure review <files-in-diff>`.
- **Secrets found in Step 2's scan.** Lead with `/supersecure secrets` — that's a P0 to clear first.
- **Probe target ready, file written in Step 4.** Lead with `/supersecure probe <origin>` as a follow-up.

Keep recommendations to 2–3 pointed picks. The full command menu is one bare `/supersecure` away.

## Severity criteria

Skipping init isn't itself a vulnerability. It produces lower-quality output downstream. See the `SECURITY.md` [severity ladder](../../SECURITY.md#severity-ladder) — issues surfaced by *missing* setup are graded normally; the rubric doesn't change because setup didn't run.

What *does* change: workflow verbs warn and reduce confidence when threat model is missing. `probe` refuses outright when authorization file is missing or stale — that's a hard gate, not a severity question.

## References

- OWASP SAMM (Security Assurance Maturity Model) — <https://owaspsamm.org/> (the "Threat Assessment" practice maps to what init bootstraps)
- NIST SP 800-154 (Data-Centric System Threat Modeling) — <https://csrc.nist.gov/pubs/sp/800/154/ipd>
- Microsoft STRIDE — <https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats>
- `.supercode/CONTRACTS.md` §7 (authorization-gating contract) — internal
