# CSRF — Cross-Site Request Forgery

## What it is

CSRF is when a third-party site causes the user's browser to send a state-changing request to your app, using the user's existing session. The attacker doesn't read the response — they don't need to. They cause the side effect: transfer money, change email, delete data. The vulnerability exists because browsers send cookies on cross-origin form submits and image requests by default.

Three controls defeat it, layered: **SameSite cookies** (defense in depth), **synchronizer tokens or double-submit cookies** (per-request), and **`Origin`/`Referer` check** (server-side allowlist).

## How it fails

- **No token, cookie-auth POST**: `<form action="https://bank.example/transfer" method=POST hidden><input name=to value=evil><input name=amount value=10000></form><script>document.forms[0].submit()</script>` — victim visits attacker page; bank sees a legit-looking POST with the victim's session cookie.
- **GET endpoint that mutates state**: `GET /account/delete` triggered by `<img src="https://app.example/account/delete">`. State-changing GETs are CSRF-by-design.
- **Token present but not validated**: many frameworks ship a `csrfToken` middleware but only generate the token, never compare. A grep for the generator without the comparer catches this.
- **Token tied to user but not to request**: a token reused across requests lets an attacker replay an exfiltrated token. Bind to session id + (optional) per-request nonce.
- **`@csrf_exempt` / `skip_before_action :verify_authenticity_token` on a cookie-auth endpoint** — see ban-list entries `no-csrf-disabled-django` and `no-csrf-disabled-rails`.
- **Spring `csrf().disable()` on a session-auth app** — see `no-spring-disable-csrf`.

## How to detect

- **Static (source review)**:
  - Run `node skill/scripts/ban-check.mjs <dir>` — flags `@csrf_exempt`, `skip_before_action :verify_authenticity_token`, `csrf().disable()`.
  - Grep state-changing handlers (`POST|PUT|DELETE|PATCH`) and verify each has CSRF middleware in scope:
    ```bash
    grep -RE "@app\\.(post|put|delete|patch)|router\\.(post|put|delete|patch)|@(Post|Put|Delete|Patch)Mapping" src/
    ```
  - Confirm `SameSite` on every session cookie (cross-reference `reference/cookies.md`).
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`.
  - Inspect cookie attributes:
    ```bash
    curl -sI "$URL" | grep -i set-cookie
    ```
  - Send an `Origin: https://evil.example` POST with no token (only to authorized targets; the server should reject with 403). Do not retry past a single check.

## How to fix

Canonical pattern: **session-auth + cookies → tokens are mandatory**; **bearer-token-only APIs → tokens are unnecessary** (the browser doesn't auto-attach a bearer header cross-origin). Modern stack: `SameSite=Lax` (or `Strict`) on the session cookie, plus a per-session synchronizer token issued via meta tag / hidden form field, validated on every state-changing handler. For SPAs that POST JSON, the double-submit cookie pattern (token in cookie + same token echoed in a custom header) avoids server-side state.

### Stack snippets

**Express (with `csurf` replacement; `csurf` is unmaintained — use `csrf-csrf`)**:
```js
import session from 'express-session';
import { doubleCsrf } from 'csrf-csrf';

app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { httpOnly: true, secure: true, sameSite: 'lax' },
}));

const { doubleCsrfProtection, generateToken } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET,
  cookieName: '__Host-csrf',
  cookieOptions: { httpOnly: true, secure: true, sameSite: 'lax', path: '/' },
});

app.get('/csrf', (req, res) => res.json({ token: generateToken(req, res) }));
app.use(doubleCsrfProtection);  // POST/PUT/DELETE will be 403 without a valid token
```

**Next.js (App Router server actions)**: server actions are bound to the user's session and validated by Next.js; for custom POST routes use `next-csrf` or roll the double-submit pattern as above. Pages Router: same as Express via `csrf-csrf` in `getServerSideProps`-adjacent middleware.

**Django**:
```python
# settings.py
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',  # required
    ...
]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True

# template: <form method="post">{% csrf_token %}...</form>
# Do NOT @csrf_exempt cookie-auth views. If a webhook genuinely needs to skip,
# move it to a separate URL prefix with bearer-token auth.
```

**Flask (Flask-WTF)**:
```python
from flask_wtf.csrf import CSRFProtect
csrf = CSRFProtect(app)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    WTF_CSRF_TIME_LIMIT=3600,
)
# Templates: <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

**FastAPI**: FastAPI has no built-in CSRF (it targets bearer-token APIs). If you serve cookie-auth pages, add `fastapi-csrf-protect`:
```python
from fastapi_csrf_protect import CsrfProtect
@CsrfProtect.load_config
def get_config():
    return [('secret_key', os.environ['CSRF_SECRET']), ('cookie_samesite', 'lax')]
@app.post('/transfer')
def transfer(req: Request, csrf: CsrfProtect = Depends()):
    csrf.validate_csrf(req)
    ...
```

**Rails**:
```ruby
# Rails ships CSRF on by default for cookie-auth controllers.
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception   # default
end
# Do not `skip_before_action :verify_authenticity_token` on cookie-auth controllers.
# For API-only Rails apps, ActionController::API already omits it.
```

**Spring**:
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
  http
    .csrf(c -> c.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())) // double-submit
    .authorizeHttpRequests(a -> a.anyRequest().authenticated());
  return http.build();
}
// Disable CSRF ONLY for stateless bearer APIs:
// http.csrf(AbstractHttpConfigurer::disable)  -- and only if there is no session cookie.
```

**Static sites**: N/A — no server-side state.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- CSRF on auth-changing endpoint (email change, password reset, MFA toggle) without protection → **P0** (account takeover).
- CSRF on any state-changing endpoint on a session-auth site (transfers, posts, role assignment) → **P1**.
- CSRF on a low-impact, non-auth endpoint (e.g., toggle a UI preference) → **P2**.
- Pure bearer-token API with no cookie auth and no CSRF middleware → **N/A** (not exploitable cross-origin); flag only if you also see `withCredentials: true` or any cookie-auth path.
- Missing `SameSite=Lax` on session cookie but token middleware enforces → **P3** hardening gap.

## References

- OWASP: [Cross Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- CWE-352: [Cross-Site Request Forgery](https://cwe.mitre.org/data/definitions/352.html)
- MDN: [SameSite cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite)
- IETF RFC 6749 §10.12 (CSRF in OAuth flows)
