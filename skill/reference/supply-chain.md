# Supply chain

## What it is

Supply-chain security is about **everything you load that you didn't author**: third-party JS via `<script src>`, npm packages and their post-install scripts, container base images, GitHub Actions, and the CDN that serves your assets. The threat model is broader than "known CVEs" (which `reference/deps.md` covers): the dep was clean yesterday, the maintainer's account got phished today, and now `4.17.21+1` exfiltrates env vars. The defenses are layered: **pinned versions with hashes**, **Subresource Integrity** for browser-loaded assets, **scoped permissions** for CI tokens, and **SBOM + provenance** so you can answer "what was in build 42?" months later.

## How it fails

- **Maintainer account takeover**: `event-stream`, `ua-parser-js`, `coa`, `rc`, `flatmap-stream` — all real npm incidents where a published patch shipped malware to millions.
- **Typosquatting**: `requests` vs `request` vs `requets` vs `python-requests`; a single typo in `package.json` installs the attacker's package.
- **Post-install scripts**: `pnpm install` runs every dep's `postinstall` lifecycle script unless `--ignore-scripts`; a fresh install on a dev laptop with AWS creds in env is now leaking them.
- **CDN MITM / replacement**: `<script src="https://some-cdn.example/x.js">` without `integrity=` — the CDN, or anyone who breaches it, can ship arbitrary JS to your users. Ban-list `no-sri-missing-cross-origin-script`.
- **Pinned major, floating patch**: `"library": "^1.2.3"` resolves to whatever 1.x latest is. Lockfile mitigates only if it's actually used in CI/prod.
- **GitHub Actions consuming `@v3`**: floating tags get retagged when the maintainer publishes 3.1.0. SHA-pin Actions used in any context that touches secrets.
- **Container base image `ubuntu:latest`** rebuilds and the OS-level libs change under you. Pin to a digest.

## How to detect

- **Static (source review)**:
  - Run `node skill/scripts/sri-check.mjs <dir-or-html>` — scans HTML files (or fetched HTML from a URL) for cross-origin `<script src>` / `<link rel=stylesheet>` lacking `integrity=` and `crossorigin=`.
  - Run `node skill/scripts/ban-check.mjs <dir>` — flags `no-sri-missing-cross-origin-script` and any committed `package-lock` discrepancies you've added to the ban list.
  - Verify lockfile integrity: `npm ci --dry-run`, `pnpm install --frozen-lockfile --dry-run`.
  - Audit `package.json` `scripts` for `preinstall`/`postinstall`/`prepublish` that run shell commands sourced from a dep.
  - Audit GitHub Actions YAML: every `uses:` should pin to a SHA (`uses: actions/checkout@b4ffde...`), not a moving tag.
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`.
  - Fetch the HTML and inspect:
    ```bash
    curl -s "$URL" | grep -E "<script\\s+[^>]*src=" | head -50
    ```

## How to fix

Canonical pattern:

1. **Pin** — lockfile in repo; CI uses `--frozen-lockfile`; image digests, not tags; GitHub Actions to SHA.
2. **Hash** — lockfile records integrity hashes (default in modern npm/pnpm/yarn). For Python, `pip-compile --generate-hashes`. For Bundler, `bundle config disable_checksum_validation false`.
3. **Disable lifecycle scripts** for installs you don't trust: `npm ci --ignore-scripts`. Allowlist the specific deps that genuinely need them.
4. **SRI** every cross-origin asset. Or self-host the asset. Or use a CDN that signs responses.
5. **SBOM** — generate at build time (`syft`, `cyclonedx-npm`, `cdxgen`); store with the artifact.
6. **Provenance** — sign builds with Sigstore/cosign; verify on deploy.
7. **Renovate / Dependabot** to keep this current.

### Stack snippets

**Subresource Integrity (any frontend that loads cross-origin JS/CSS)**:
```html
<script
  src="https://cdn.example.com/lib/3.1.4/lib.min.js"
  integrity="sha384-OXq...your-hash-here..."
  crossorigin="anonymous"></script>
```
Generate the hash:
```bash
curl -s https://cdn.example.com/lib/3.1.4/lib.min.js \
  | openssl dgst -sha384 -binary | openssl base64 -A
```

**Express / Next.js (CSP `require-sri-for`)**: modern browsers don't ship `require-sri-for` anymore; instead, ship CSP that forbids inline + cross-origin script by host:
```
Content-Security-Policy:
  default-src 'self';
  script-src 'self' https://cdn.example.com;
  ...
```
Plus SRI on each `<script>`. See `reference/csp.md`.

**Next.js**: serve assets from your own origin (`/_next/static/...`) — Next handles hashing and immutable caching. For external CDNs, set `integrity=` on the `<script>` tag in `_document.tsx`.

**Django**:
```python
# settings.py
INSTALLED_APPS += ['sri']  # django-sri or similar; or write a templatetag
# Template:
# <script src="{% static 'lib.js' %}" integrity="{% sri 'lib.js' %}" crossorigin="anonymous"></script>
```
Static-asset hashing pipeline (`ManifestStaticFilesStorage`) already gives you content-addressed URLs; SRI is for *cross-origin* assets specifically.

**Flask / FastAPI**: use `flask-sri` or generate hashes at build time and inject into the template via a context processor.

**Rails**:
```ruby
# config/initializers/content_security_policy.rb
# Rails 7+ asset pipeline (Sprockets/Propshaft) generates integrity hashes; use:
javascript_include_tag 'application', integrity: true   # serves the hash
```

**Spring (Thymeleaf)**: include integrity at build time via a Maven/Gradle task that writes `${integrity.app}` to the template model. Or self-host and let Spring's `ResourceUrlProvider` content-hash the URLs.

**Static sites (Cloudflare Pages / Vercel / Netlify)**:
- Self-host assets where possible; the platform fingerprints URLs.
- For required cross-origin (Stripe Elements, Google Analytics), add SRI manually.
- Set strict CSP via `_headers` (Cloudflare/Netlify) or `vercel.json` `headers`.

**CI hardening**:
```yaml
# .github/workflows/build.yml
- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11  # SHA-pin, not @v4
- uses: actions/setup-node@1d0ff469b7ec7b3cb9d8673fde0c81c44821de2a
- run: npm ci --ignore-scripts            # don't run dep lifecycle hooks blindly
- run: node skill/scripts/dep-audit.mjs .  # fails build on critical
```
SHA-pin every action that runs in a context with secrets. Use `permissions: { contents: read }` in the workflow root and escalate only where needed.

**Container base images**:
```dockerfile
# Pin to digest, not tag:
FROM node:20.18.0-bookworm-slim@sha256:abcdef...
```

### `sri-check.mjs` helper schema

```
node skill/scripts/sri-check.mjs <html-file-or-url>
→ stdout: [
    { tag: "script|link", src: "https://...", has_integrity: bool, has_crossorigin: bool },
    ...
  ]
```

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- Backdoored dep actively in the production build, post-install script runs at install time → **P0**.
- Cross-origin script without SRI on a high-traffic page → **P2** (promotes to **P1** for auth surfaces).
- CI Action consuming a floating tag with `permissions: write` → **P1**.
- Container `latest` tag in prod with no digest pin → **P2** hardening.
- `package.json` typosquat detected → **P0** if installed; **P1** if only proposed.
- Missing SBOM for shipped builds → **P3** hygiene gap.

## References

- OWASP: [Software Component Verification Standard](https://owasp.org/www-project-software-component-verification-standard/)
- CWE-829: [Inclusion of Functionality from Untrusted Control Sphere](https://cwe.mitre.org/data/definitions/829.html)
- CWE-1357: [Reliance on Insufficiently Trustworthy Component](https://cwe.mitre.org/data/definitions/1357.html)
- MDN: [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)
- SLSA framework: <https://slsa.dev>
- Sigstore: <https://www.sigstore.dev>
- NIST SP 800-204D (Software Supply Chain Security)
