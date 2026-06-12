# Cross-Origin Resource Sharing (CORS)

## What it is

CORS is the browser-enforced policy that decides whether JavaScript on origin `A` can read responses from origin `B`. The server controls the answer via four headers: `Access-Control-Allow-Origin` (which origins may read), `Access-Control-Allow-Credentials` (may they include cookies?), `Access-Control-Allow-Methods` / `Access-Control-Allow-Headers` (what may they send), and `Access-Control-Expose-Headers` (what may they read back). The two failure modes that matter are **origin reflection plus credentials** (which turns CORS into "every site is a logged-in client") and **wildcard `*` with credentials** (which most browsers reject, but the *intent* of which is usually wrong). Treat the `Origin` header as user-controlled input — because it is.

## How it fails

- **Reflection-of-origin plus credentials** — server reads the incoming `Origin: https://evil.com` and echoes it back as `Access-Control-Allow-Origin: https://evil.com` with `Access-Control-Allow-Credentials: true`. Input: a logged-in user visits `evil.com` → outcome: a script there can call `fetch('https://yourapp.com/me', {credentials:'include'})` and read the response with the victim's session cookies. Same-origin policy is dead for that target.
- **Wildcard origin plus credentials** — `Access-Control-Allow-Origin: *` plus `Access-Control-Allow-Credentials: true`. Modern browsers reject this combination, but the underlying intent ("be permissive") almost always means the developer wanted reflection. Treat this combination as a P0 finding even though the browser blocks it — it signals a misconfiguration somewhere else.
- **Suffix-match origin whitelist** — `if origin.endswith('.example.com'): allow`. Input: attacker registers `evil.example.com.attacker.com` → outcome: passes the check (Python's `endswith` does substring match, not domain match).
- **`null` origin allowed** — `Access-Control-Allow-Origin: null` ships intentionally to support `file://` or sandboxed iframes. Input: attacker hosts payload in a sandboxed iframe (`<iframe sandbox="allow-scripts">` with attacker-controlled HTML) → outcome: that iframe's origin is `null` and matches your policy.
- **Subdomain takeover via dangling DNS** — `Access-Control-Allow-Origin: https://docs.example.com`. Input: `docs.example.com` was on Heroku, the app was deleted, the CNAME still points there → outcome: attacker claims the Heroku app, owns that origin, hits your API with credentials.
- **Exposed-headers leakage** — `Access-Control-Expose-Headers: *` (or a long list) on a CORS-allowed cross-origin response. Input: cross-origin JS reads response headers it shouldn't (e.g. an internal `X-Internal-Request-Id` it can correlate with leaked logs) → outcome: information disclosure that helps the attacker plan the next step.
- **Preflight wildcards** — `Access-Control-Allow-Methods: *` and `Access-Control-Allow-Headers: *`. Input: any cross-origin XHR with a custom `Authorization` header passes preflight → outcome: every API surface is reachable cross-origin once you trick credentials through.

## How to detect

**Static (source review):**

```sh
rg -n "cors\\(|CorsMiddleware|allow_origins|cors_handler|Access-Control-Allow" \
   --type-add 'web:*.{js,ts,py,rb,java,kt,go,toml,yml,yaml,conf}' --type web
```

Things to flag (matched by the ban list — see `no-cors-wildcard-with-credentials`, `no-cors-origin-true`, `no-permissive-cors-anywhere` in `SECURITY.md`):

- `origin: true` in `cors({...})` for Express. Almost always means "reflect whatever comes in".
- `allow_origins=['*']` with `allow_credentials=True` in FastAPI / Starlette.
- `CORS_ALLOW_ALL_ORIGINS = True` with `CORS_ALLOW_CREDENTIALS = True` in Django.
- `Access-Control-Allow-Origin: *` on an endpoint that returns user-specific data.
- Custom origin matchers using `startswith` / `endswith` / regex without anchors (`^` / `$`).
- Hand-rolled `setHeader('Access-Control-Allow-Origin', req.headers.origin)` — that's reflection.

**Live (probe — requires probe-auth):**

```sh
node skill/scripts/cors-eval.mjs https://your-origin.example.com/api/me
```

The script sends OPTIONS preflight + GET with 5 test origins: same-origin, `https://evil.com`, `null`, `https://www.your-origin.example.com`, and `file://`. It flags:

- Origin reflection (any test origin echoed back unchanged)
- `Access-Control-Allow-Credentials: true` paired with reflection or wildcard
- `null` origin acceptance
- Subdomain wildcards
- Exposed headers leakage

Quick manual checks:

```sh
# Reflection test:
curl -i -H "Origin: https://evil.example" https://your-origin.example.com/api/me

# Preflight test:
curl -i -X OPTIONS \
  -H "Origin: https://evil.example" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: authorization" \
  https://your-origin.example.com/api/me
```

If the response includes `Access-Control-Allow-Origin: https://evil.example` you have an origin-reflection bug.

## How to fix

The canonical pattern: an **explicit allow-list of exact origins**, with **`Access-Control-Allow-Credentials: true` only when the route actually needs cookies**. Never reflect arbitrary origins. Never rely on the browser to enforce `*`+credentials — the misconfiguration is the smoke.

Decision tree:

1. **Public read-only API with no cookies?** → `Access-Control-Allow-Origin: *`, no credentials, no Vary. Document this is intentional with a comment.
2. **Same-origin API only?** → don't enable CORS at all.
3. **Cross-origin with cookies?** → exact origin allow-list + `Vary: Origin` header (so caches don't return one origin's response to another).
4. **First-party multi-subdomain?** → allow-list every subdomain explicitly, or compute it from a config not from request input.

### Express

```js
import cors from 'cors'

const ALLOWED = new Set([
  'https://app.example.com',
  'https://admin.example.com',
])

app.use(cors({
  origin(origin, cb) {
    if (!origin || ALLOWED.has(origin)) return cb(null, origin)  // echo only allow-listed origins
    return cb(new Error('Not allowed by CORS'))
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 600,
}))
```

**Banned** (per `SECURITY.md`):

```js
app.use(cors({ origin: true, credentials: true }))           // reflects any origin
app.use(cors({ origin: '*', credentials: true }))            // browser rejects, intent is wrong
res.setHeader('Access-Control-Allow-Origin', req.headers.origin)  // hand-rolled reflection
```

### Next.js

For API routes (`app/api/*/route.ts`):

```ts
const ALLOWED = new Set(['https://app.example.com'])

export async function GET(req: Request) {
  const origin = req.headers.get('origin') ?? ''
  const headers: Record<string, string> = { 'Vary': 'Origin' }
  if (ALLOWED.has(origin)) {
    headers['Access-Control-Allow-Origin'] = origin
    headers['Access-Control-Allow-Credentials'] = 'true'
  }
  return new Response(JSON.stringify({ ok: true }), { headers })
}

export async function OPTIONS(req: Request) {
  const origin = req.headers.get('origin') ?? ''
  if (!ALLOWED.has(origin)) return new Response(null, { status: 403 })
  return new Response(null, {
    headers: {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Methods': 'GET, POST',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '600',
      'Vary': 'Origin',
    },
  })
}
```

### Django

```py
# settings.py — django-cors-headers
INSTALLED_APPS += ['corsheaders']
MIDDLEWARE = ['corsheaders.middleware.CorsMiddleware', *MIDDLEWARE]

CORS_ALLOWED_ORIGINS = [
    'https://app.example.com',
    'https://admin.example.com',
]
CORS_ALLOW_CREDENTIALS = True
CORS_ALLOW_METHODS = ['GET', 'POST', 'PUT', 'DELETE']
CORS_ALLOW_HEADERS = ['authorization', 'content-type']
CORS_PREFLIGHT_MAX_AGE = 600

# Never set CORS_ALLOW_ALL_ORIGINS = True together with CORS_ALLOW_CREDENTIALS = True.
```

### Flask

```py
from flask_cors import CORS

CORS(app,
     resources={r"/api/*": {"origins": [
        "https://app.example.com",
        "https://admin.example.com",
     ]}},
     supports_credentials=True,
     methods=["GET", "POST", "PUT", "DELETE"],
     allow_headers=["Authorization", "Content-Type"],
     max_age=600)
```

### FastAPI

```py
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://app.example.com",
        "https://admin.example.com",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["authorization", "content-type"],
    max_age=600,
)
```

**Banned**:

```py
CORSMiddleware(allow_origins=["*"], allow_credentials=True)   # silently downgrades to no-credentials on Starlette but the intent is unsafe
```

### Rails

```ruby
# config/initializers/cors.rb
Rails.application.config.middleware.insert_before 0, Rack::Cors do
  allow do
    origins 'https://app.example.com', 'https://admin.example.com'
    resource '/api/*',
      headers: %w[Authorization Content-Type],
      methods: [:get, :post, :put, :delete],
      credentials: true,
      max_age: 600
  end
end
```

### Spring

```java
@Bean
CorsConfigurationSource corsSource() {
  var cfg = new CorsConfiguration();
  cfg.setAllowedOrigins(List.of("https://app.example.com", "https://admin.example.com"));
  cfg.setAllowedMethods(List.of("GET","POST","PUT","DELETE"));
  cfg.setAllowedHeaders(List.of("Authorization","Content-Type"));
  cfg.setAllowCredentials(true);
  cfg.setMaxAge(600L);
  var source = new UrlBasedCorsConfigurationSource();
  source.registerCorsConfiguration("/api/**", cfg);
  return source;
}
```

**Banned**: `cfg.setAllowedOriginPatterns(List.of("*"))` with `setAllowCredentials(true)` — same misconfiguration class.

### Exposed-headers hygiene

Default deny. Only expose headers cross-origin JS actually needs:

```http
Access-Control-Expose-Headers: X-Request-Id, X-RateLimit-Remaining
```

Never expose `Set-Cookie`, `Authorization`, or anything starting with `X-Internal-`.

### Vary header

Whenever the allow-origin value depends on the request's `Origin`, set `Vary: Origin`. Otherwise a downstream cache may serve one origin's allow-origin to a different requester:

```http
Vary: Origin
```

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- **Origin reflection + `Allow-Credentials: true`** on any authenticated endpoint → **P0** (matches `no-cors-wildcard-with-credentials` and `no-cors-origin-true` in the ban list). Effectively removes same-origin policy for that endpoint.
- **`null` origin allowed + credentials** on authenticated endpoint → **P0** (sandboxed iframe escape).
- **Suffix / regex origin matcher with `endswith` / unanchored regex** → **P1** (attacker can register a matching domain).
- **Wildcard `Access-Control-Allow-Origin: *` on endpoints that return user-specific data**, even without credentials → **P2** (matches `no-permissive-cors-anywhere`; OK for genuinely public APIs).
- **Subdomain in allow-list that no longer resolves to you (dangling DNS)** → **P1** (subdomain takeover chains to your API).
- **Missing `Vary: Origin` with dynamic allow-origin** → **P2** (cache poisoning).
- **`Access-Control-Expose-Headers: *`** on a cross-origin response → **P2** (information disclosure).
- **CORS not configured at all on a same-origin-only app** → **P3** (working as intended; no finding).

## References

- OWASP: [Cross-Origin Resource Sharing Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Origin_Resource_Sharing_Cheat_Sheet.html)
- CWE: [CWE-942 Permissive Cross-domain Policy with Untrusted Domains](https://cwe.mitre.org/data/definitions/942.html), [CWE-346 Origin Validation Error](https://cwe.mitre.org/data/definitions/346.html)
- Fetch spec: [CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)
- MDN: [Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS), [Access-Control-Allow-Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin)
- PortSwigger: [Exploiting CORS misconfigurations](https://portswigger.net/web-security/cors)
