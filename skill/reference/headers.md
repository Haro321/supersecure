# Security headers

## What it is

Security headers are HTTP response headers the browser interprets as defense-in-depth instructions: lock the connection to HTTPS (`Strict-Transport-Security`), block clickjacking (`X-Frame-Options`, or `frame-ancestors` in CSP), forbid MIME sniffing (`X-Content-Type-Options`), trim referrer leakage (`Referrer-Policy`), and disable unused powerful features (`Permissions-Policy`). They are cheap to set, expensive to forget — most are one line at the edge or in middleware. CSP and cookies have their own deeper docs (`csp.md`, `cookies.md`); this doc covers the rest.

## How it fails

- **HSTS downgrade** — site has HTTPS but no `Strict-Transport-Security`; a coffee-shop attacker MITMs the first plain-`http://` request and never lets the browser upgrade. Input: user types `example.com` → outcome: attacker proxies all traffic until the user closes the tab.
- **Clickjacking via iframe** — site has no `X-Frame-Options: DENY` and no `frame-ancestors` in CSP. Input: attacker embeds your account-settings page in `evil.com` under an invisible div with a "free iPhone" button → outcome: the user thinks they clicked the prize but clicked "delete account".
- **MIME sniffing → stored XSS** — user uploads `avatar.jpg` whose bytes are actually HTML+JS; you serve it back as `Content-Type: image/jpeg` but without `X-Content-Type-Options: nosniff`. Input: victim clicks the image URL → outcome: browser sniffs HTML and executes the script in your origin.
- **Referrer leak** — checkout page sends `Referer: https://shop.com/checkout?cart=xxx&token=yyy` to a third-party analytics script because no `Referrer-Policy` is set. Input: any third-party request from the page → outcome: secret tokens land in someone else's logs.
- **Unrestricted Permissions** — you don't ship a `Permissions-Policy`. An ad iframe quietly asks for `geolocation` / `camera` / `microphone`; users approve it thinking the parent page asked. Input: third-party iframe → outcome: it gets sensitive sensors your site never wanted to expose.
- **Missing SRI on third-party JS** — `<script src="https://cdn.example/lib.js">` with no `integrity=` attribute. Input: CDN compromise → outcome: every visitor runs the attacker's JS in your origin (this is the supply-chain end of the headers story; the SRI scanner lives here for convenience).

## How to detect

**Static (source review):**

- Grep middleware / config for the obvious presence of each header. Anything matching but commented out is a red flag.

  ```sh
  rg -n "Strict-Transport-Security|helmet|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy" \
     --type-add 'web:*.{js,ts,py,rb,java,kt,go,toml,yml,yaml,conf,json}' --type web
  ```

- For HSTS specifically, the value matters as much as presence. Anything under one year (`max-age=31536000`) and without `includeSubDomains` is too short to count.
- Banned patterns: `'unsafe-inline'` / `'unsafe-eval'` inside a CSP belong to `csp.md`; see `no-csp-unsafe-inline` and `no-csp-unsafe-eval` in `SECURITY.md`'s ban list.

**Live (probe — requires probe-auth):**

```sh
node skill/scripts/headers-check.mjs https://your-origin.example.com
```

Reports presence + value for every header in this doc, with `status: missing|weak|ok` and a severity tag. For external `<script>` and `<link>` SRI coverage:

```sh
node skill/scripts/sri-check.mjs https://your-origin.example.com
```

Quick manual check:

```sh
curl -sI https://your-origin.example.com | rg -i "strict-transport|x-frame|x-content|referrer|permissions"
```

## How to fix

The canonical set, applied at the edge if you can (one place, every response, including 4xx/5xx). Reverse-proxy / CDN beats per-framework middleware whenever you have one. If you must do it in app code, set every header on every response, not just the happy path.

**Recommended values:**

```http
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
```

`X-Frame-Options: DENY` is the conservative default; switch to `SAMEORIGIN` only if you genuinely embed your own pages. Modern alternative is CSP's `frame-ancestors 'none'` — set both for older-browser coverage.

`HSTS preload` requires that **every** subdomain serves HTTPS forever and you've submitted the apex to [hstspreload.org](https://hstspreload.org/). Don't enable `preload` until you're certain.

### Express

```js
import helmet from 'helmet'

app.use(helmet({
  strictTransportSecurity: { maxAge: 63072000, includeSubDomains: true, preload: true },
  frameguard: { action: 'deny' },
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  permittedCrossDomainPolicies: false,
}))

app.use((req, res, next) => {
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), interest-cohort=()')
  next()
})
```

### Next.js

`next.config.js` is the right altitude — it applies to API routes and static assets uniformly:

```js
const securityHeaders = [
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
]

module.exports = {
  async headers() {
    return [{ source: '/:path*', headers: securityHeaders }]
  },
}
```

### Django

```py
# settings.py
SECURE_HSTS_SECONDS = 63072000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'
X_FRAME_OPTIONS = 'DENY'

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    # ...
]
```

`Permissions-Policy` isn't first-class in Django; set it via your reverse proxy or a tiny middleware:

```py
class PermissionsPolicyMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        response = self.get_response(request)
        response['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        return response
```

### Flask

```py
from flask import Flask
from flask_talisman import Talisman

app = Flask(__name__)
Talisman(
    app,
    force_https=True,
    strict_transport_security=True,
    strict_transport_security_max_age=63072000,
    strict_transport_security_include_subdomains=True,
    strict_transport_security_preload=True,
    frame_options='DENY',
    referrer_policy='strict-origin-when-cross-origin',
)

@app.after_request
def add_headers(resp):
    resp.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp
```

### FastAPI

```py
from fastapi import FastAPI
from starlette.middleware.base import BaseHTTPMiddleware

class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        resp = await call_next(request)
        resp.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains; preload'
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        resp.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        return resp

app = FastAPI()
app.add_middleware(SecurityHeaders)
```

### Rails

```ruby
# config/application.rb
config.force_ssl = true
config.ssl_options = { hsts: { expires: 63072000, subdomains: true, preload: true } }

config.action_dispatch.default_headers.merge!(
  'X-Frame-Options' => 'DENY',
  'X-Content-Type-Options' => 'nosniff',
  'Referrer-Policy' => 'strict-origin-when-cross-origin',
  'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()'
)
```

### Spring

```java
@Configuration
public class SecurityConfig {
  @Bean
  SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
      .headers(headers -> headers
        .httpStrictTransportSecurity(h -> h.includeSubDomains(true).maxAgeInSeconds(63072000).preload(true))
        .frameOptions(f -> f.deny())
        .contentTypeOptions(Customizer.withDefaults())
        .referrerPolicy(r -> r.policy(ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
        .permissionsPolicy(p -> p.policy("camera=(), microphone=(), geolocation=()"))
      );
    return http.build();
  }
}
```

### Static sites — Cloudflare Pages

`_headers` at the project root (Cloudflare Pages, Netlify, Cloudflare Workers Sites):

```
/*
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```

### Static sites — Vercel

`vercel.json`:

```json
{
  "headers": [{
    "source": "/(.*)",
    "headers": [
      { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" },
      { "key": "X-Frame-Options", "value": "DENY" },
      { "key": "X-Content-Type-Options", "value": "nosniff" },
      { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
      { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
    ]
  }]
}
```

### Static sites — Netlify

`netlify.toml` (or `_headers` as above):

```toml
[[headers]]
  for = "/*"
  [headers.values]
    Strict-Transport-Security = "max-age=63072000; includeSubDomains; preload"
    X-Frame-Options = "DENY"
    X-Content-Type-Options = "nosniff"
    Referrer-Policy = "strict-origin-when-cross-origin"
    Permissions-Policy = "camera=(), microphone=(), geolocation=()"
```

### Subresource Integrity (SRI)

Every external `<script>` and `<link rel="stylesheet">` must carry an `integrity=` hash and `crossorigin="anonymous"`:

```html
<script src="https://cdn.example.com/lib@1.2.3.js"
        integrity="sha384-xxxxx"
        crossorigin="anonymous"></script>
```

Generate the hash:

```sh
curl -s https://cdn.example.com/lib@1.2.3.js \
  | openssl dgst -sha384 -binary | openssl base64 -A
```

If you control the asset, prefer self-hosting over a third-party CDN. If you don't, pin a version (no floating tags) and SRI-hash it.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- **Missing HSTS on an HTTPS-only site that handles auth or PII** → **P1**. The site is one hostile-network session away from credential capture, even though everything inside the session is fine.
- **Missing `X-Frame-Options` / CSP `frame-ancestors` on any auth, billing, or settings surface** → **P1** (clickjacking on a state-changing page). On a marketing page with no actions → **P3**.
- **Missing `X-Content-Type-Options: nosniff` when you also serve user-uploaded files from the same origin** → **P2** (MIME sniff → stored XSS chain). Same header missing on a static-only site → **P3**.
- **Missing `Referrer-Policy`** on a site that puts tokens in URLs or talks to third-party scripts → **P2**. Pure marketing site with no tokens → **P3**.
- **Missing `Permissions-Policy`** → **P3** by default. Promote to **P2** if you embed third-party iframes that could request `camera` / `microphone` / `geolocation`.
- **External `<script>` without SRI from a CDN you don't control** → **P1** (any CDN compromise pwns every visitor in your origin). Self-hosted asset without SRI → **P3** (defense-in-depth only).

## References

- OWASP: [Secure Headers Project](https://owasp.org/www-project-secure-headers/), [HSTS Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html), [Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- CWE: [CWE-693 Protection Mechanism Failure](https://cwe.mitre.org/data/definitions/693.html), [CWE-1021 Improper Restriction of Rendered UI Layers (clickjacking)](https://cwe.mitre.org/data/definitions/1021.html), [CWE-319 Cleartext Transmission of Sensitive Information](https://cwe.mitre.org/data/definitions/319.html)
- NIST: [SP 800-52 Rev. 2 — Guidelines for TLS Implementations](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)
- MDN: [Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security), [X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options), [Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy), [Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy), [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity)
- HSTS preload submission: [hstspreload.org](https://hstspreload.org/)
