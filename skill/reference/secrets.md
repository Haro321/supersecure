# Secrets

## What it is

Secrets are any string that grants authority: API keys, OAuth client secrets, JWT signing keys, DB passwords, encryption keys, third-party tokens, webhook signing secrets, and TLS private keys. The hard-and-fast rule is: **secrets live in environment variables or a secrets manager, never in source, never in client-side bundles**. The cost of a leak is **rotation across every downstream system** — and the only cheap rotation is the one you do before the leak goes public.

## How it fails

- **Hardcoded in source**: `const stripeKey = "sk_live_..."` (ban-list `no-hardcoded-stripe-secret`). Even on a private repo, every employee, CI box, and laptop now has it; even after deletion, git history still has it.
- **`NEXT_PUBLIC_` / `VITE_` prefix**: anything with that prefix ships in the client bundle. `NEXT_PUBLIC_STRIPE_SECRET` is a billable disaster. Ban-list `no-next-public-secret`, `no-vite-env-secret`.
- **`dangerouslyAllowBrowser: true` in Anthropic/OpenAI SDKs**: your LLM API key ships to every browser visitor. Ban-list `no-dangerously-allow-browser`.
- **AWS key (`AKIA...`) / Slack token (`xox?...`) / GitHub token (`gh[pousr]_...`) / PEM private key block in source**: ban-list `no-hardcoded-secret-aws`, `no-hardcoded-slack-token`, `no-hardcoded-github-token`, `no-hardcoded-private-key`.
- **`.env` committed**: `git ls-files | grep '\.env$'` returns hits. The file is "private" until the repo is cloned.
- **Logged secrets**: `logger.info("auth", { token })` lands in Datadog/CloudWatch indexed and searchable. Ban-list `no-secret-in-console-log`. See `reference/logging.md`.
- **Test fixtures with real keys**: `const apiKey = "sk_live_..."` in `__tests__` — same leak as anywhere else.
- **Stack trace exposes env**: a production error page rendering `process.env` (Flask debug, Django DEBUG=True, Next.js dev mode in prod). Ban-list `no-flask-debug-true`, `no-django-debug-true-prod`.

## How to detect

- **Static (source review)**:
  - Run `node skill/scripts/secret-scan.mjs <dir>` — scans for AWS / GCP / Azure keys, GitHub / Slack / Stripe tokens, JWT secrets, hex API keys, DB connection strings, committed `.env`.
  - Run `node skill/scripts/ban-check.mjs <dir>` for the public-prefix and `dangerouslyAllowBrowser` patterns.
  - Audit `.gitignore` includes `.env`, `.env.*`, `.env.local`, `*.pem`, `*.key`.
  - History check: `git log --all -p | grep -E "AKIA[0-9A-Z]{16}|sk_live_|xox[abprs]-"` — even a removed commit still surfaces in clones.
  - `git secrets`, `gitleaks`, `trufflehog` are stronger than our regex pass; if the user has them locally, run those.
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Fetch the JS bundle and grep:
    ```bash
    curl -s "$URL/_next/static/chunks/main.js" | grep -E "sk_live_|AKIA|xox[abprs]-|-----BEGIN" || echo OK
    ```
  - Check `/.env`, `/.git/config`, `/config.yml` for misconfigured static serving.

## How to fix

Canonical pattern:

1. **Source must not contain production secrets.** Period.
2. **Local dev** uses `.env.local` (gitignored). The repo may ship `.env.example` with non-secret placeholders.
3. **CI** loads secrets from the CI provider's secret store. PRs from forks do NOT receive secrets.
4. **Production** uses the cloud secrets manager (AWS Secrets Manager, GCP Secret Manager, Vault, Doppler, Infisical) injected at boot, OR the platform's secret env (Vercel, Netlify, Fly, Render).
5. **Rotation plan exists** for every secret class. Keys older than the policy (e.g., 90 days) auto-alert.
6. **On suspected leak**: rotate first, investigate second. Treat any leak as compromised.

### Stack snippets

**Express**:
```js
import 'dotenv/config';                 // dev only; in prod the platform injects env
const stripeKey = process.env.STRIPE_SECRET_KEY;
if (!stripeKey) throw new Error('STRIPE_SECRET_KEY not set'); // fail closed at boot
```
Never `const stripeKey = "sk_live_..."`. Never log `stripeKey`.

**Next.js**:
```ts
// Server-only (App Router server components / route handlers / server actions):
const apiKey = process.env.STRIPE_SECRET_KEY;       // not exposed to the bundle
// Client (avoid for secrets):
const PUBLISHABLE = process.env.NEXT_PUBLIC_STRIPE_PK;  // public key only; the literal word PUBLIC
// Do NOT do: NEXT_PUBLIC_STRIPE_SECRET  -- inlined into every browser bundle
// Do NOT instantiate Anthropic/OpenAI SDK in the client with dangerouslyAllowBrowser: true.
```

**Django**:
```python
# settings.py
import os
SECRET_KEY = os.environ['DJANGO_SECRET_KEY']   # crash on missing
STRIPE_SECRET_KEY = os.environ['STRIPE_SECRET_KEY']
DEBUG = os.environ.get('DJANGO_DEBUG') == '1'  # default off; only env-truthy enables
# Never DEBUG = True committed to the repo for "prod".
```

**Flask**:
```python
app.config['SECRET_KEY'] = os.environ['FLASK_SECRET_KEY']  # required
# Never app.run(debug=True) in production. Ban-list no-flask-debug-true.
```

**FastAPI**:
```python
from pydantic_settings import BaseSettings
class Settings(BaseSettings):
    stripe_secret_key: str
    db_url: str
    class Config: env_file = '.env'   # local only; in prod the platform sets env
settings = Settings()                 # raises if missing
```

**Rails**:
```ruby
# Use Rails credentials (encrypted with master.key, master.key is gitignored):
# bin/rails credentials:edit
# Then in code: Rails.application.credentials.stripe[:secret_key]
# .gitignore: config/master.key   (must be gitignored)
```

**Spring**:
```yaml
# application.yml
stripe:
  secret-key: ${STRIPE_SECRET_KEY}   # from env; do not check in
```
Use `@Value("${stripe.secret-key}") String key;` to inject. For prod, Vault or AWS Secrets Manager via Spring Cloud Config.

**Static sites**: anything in client code is public. Static sites talking to APIs use a backend-for-frontend or a serverless function; the secret lives there, not in the bundle.

### Detection helper: `secret-scan.mjs`

This skill ships `skill/scripts/secret-scan.mjs`. Schema:
```
node skill/scripts/secret-scan.mjs <dir>
→ stdout: [
    { file, line, type: "aws|gcp|azure|github|slack|stripe|jwt|pem|env_committed",
      severity: "P0|P1|P2", snippet: "<masked>" },
    ...
  ]
```
The script is read-only; if any **P0** finding lands, treat it as a live incident — see `reference/incident.md`.

### Rotation playbook (short form)

1. Inventory: which secret was leaked, which services use it.
2. Provision a new secret in the same class (e.g., new Stripe API key).
3. Deploy code referencing the new env (overlap window where both work).
4. Revoke the old secret at the source (Stripe dashboard, AWS console, etc.).
5. Force-rotate any downstream caches/tokens derived from the old secret.
6. Audit logs for use of the old secret between leak time and revoke.
7. Post-mortem; root cause; add detection / pre-commit hook to prevent recurrence.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- Production secret in any public repo → **P0**.
- Production secret in a private repo (any kind: API key, signing key, password) → **P1** (treat as compromised; rotate).
- Secret shipped to the client (`NEXT_PUBLIC_*_SECRET`, `dangerouslyAllowBrowser`) → **P0**.
- Secret in CI logs / Sentry crumbs / build artifacts → **P1**.
- Test fixture with a real prod key → **P0** if the key is live; **P3** if it's a test key (`sk_test_`).
- `.env.example` with placeholder strings (no real secret) → not a finding.

## References

- OWASP: [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- CWE-798: [Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)
- CWE-200: [Exposure of Sensitive Information](https://cwe.mitre.org/data/definitions/200.html)
- NIST SP 800-57 (Key Management Recommendation)
- GitHub: [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
