# Cookies

## What it is

Cookies carry session state across requests, and a cookie that authenticates a user is roughly as sensitive as the password that produced it. Five `Set-Cookie` attributes decide how attackable that cookie is: **`Secure`** (HTTPS only), **`HttpOnly`** (no JS access via `document.cookie`), **`SameSite`** (when to send on cross-site navigations), **`Path`** (scope of URLs), and **`Domain`** (scope of subdomains). A session cookie missing any of `Secure` / `HttpOnly` / `SameSite` is one careless network or one XSS away from full account takeover. Prefer `__Host-` prefix names for session cookies — they enforce `Secure`, no `Domain` attribute, and `Path=/` at the browser level.

## How it fails

- **Missing `HttpOnly` on a session cookie + an XSS bug somewhere on the site** — Input: attacker exfils `document.cookie` from any reflected XSS sink → outcome: full session hijack from any single XSS, anywhere in the origin.
- **Missing `Secure` on an HTTPS-only app** — Input: attacker on the same Wi-Fi tricks the victim into one plain-`http://` request to a subdomain → outcome: the browser sends the session cookie in clear; attacker reads it off the wire.
- **`SameSite=None` without `Secure`** — Input: any modern browser → outcome: the cookie is silently dropped on the floor (browsers refuse it) AND, if older browsers still apply, the cookie is exposed to all cross-site requests with no TLS guarantee.
- **No `SameSite` on a session cookie + a CSRF endpoint** — Input: victim visits `evil.com` while logged into your app; `evil.com` posts a form to your `/transfer` endpoint → outcome: the browser sends the session cookie (default browser behavior used to be permissive; Chrome now defaults to `Lax` but other browsers and embedded WebViews differ).
- **`Domain=.example.com` on a session cookie when only `app.example.com` needs it** — Input: a different subdomain (`marketing.example.com`) gets compromised → outcome: that subdomain can read and overwrite the cookie. Cookies are NOT origin-scoped; they're domain-scoped.
- **Path-confused session cookies** — Input: you set `Path=/api`; a different feature mounts at `/api/admin` and another at `/api/public` → outcome: both share the same cookie. Cookies don't enforce sub-path isolation the way you think.
- **Plain-text session ID without rotation** — Input: a session ID that doesn't rotate on login or privilege escalation → outcome: session-fixation attacks (attacker plants a known session ID via meta-refresh, then waits for the victim to log in).
- **Cookies set by JS** — `document.cookie = 'session=...'`. Input: client-side cookie set means it can't be `HttpOnly` → outcome: any XSS sees it.

## How to detect

**Static (source review):**

```sh
rg -n "setCookie|set_cookie|Set-Cookie|res\\.cookie|cookies\\." \
   --type-add 'web:*.{js,ts,py,rb,java,kt,go}' --type web
```

Patterns to flag (matched by the ban list — see `no-insecure-cookie-session` and `no-samesite-none-without-secure` in `SECURITY.md`):

- `httpOnly: false` on any session/auth cookie.
- `secure: false` on any auth cookie in a non-dev branch.
- `sameSite: 'none'` not paired with `secure: true`.
- `document.cookie = ...` setting an auth or session cookie from the client.
- `Domain=` set wider than necessary (especially `Domain=.example.com` for what should be a single-host cookie).
- Session libs constructed without an explicit `cookie:` block — defaults may be unsafe in older versions.

**Live (probe — requires probe-auth):**

```sh
node skill/scripts/cookie-check.mjs https://your-origin.example.com/login
```

The script issues a GET that's expected to set cookies (e.g. an anonymous session) and inspects every `Set-Cookie` for `Secure`, `HttpOnly`, `SameSite`, `Path`, and `Domain`. It returns per-cookie findings tagged by severity. For session establishment specifically:

```sh
node skill/scripts/cookie-check.mjs https://your-origin.example.com/auth/login
```

Quick manual check:

```sh
curl -sI -c /tmp/cookies.txt https://your-origin.example.com/login \
  | rg -i "^set-cookie:"
```

Then scan the `Set-Cookie` lines for missing attributes.

## How to fix

The canonical pattern: name the session cookie `__Host-session` (or similar), set it with `Secure; HttpOnly; SameSite=Lax; Path=/`, and rotate the ID on every login.

**Default attribute baseline for any auth cookie:**

```http
Set-Cookie: __Host-session=ABC123; Secure; HttpOnly; SameSite=Lax; Path=/
```

Choosing `SameSite`:

- **`Lax`** — the safe default. Cookie ships on top-level GET navigations only. Defeats classic form-POST CSRF.
- **`Strict`** — never ships on cross-site requests, including following a link from another site. Higher security; can break the "logged-in landing experience" flow. Good for high-value cookies (admin sessions, payment auth).
- **`None`** — only when you genuinely need cross-site cookie inclusion (e.g. embedded SaaS iframe, OAuth callback). Always pair with `Secure`. Otherwise modern browsers will reject it.

Always rotate the session ID on:

1. Login (or any auth-state transition: SSO completion, re-auth-for-sensitive-action).
2. Privilege escalation (user → admin).
3. MFA completion.
4. Password change.

### Express (`express-session`)

```js
import session from 'express-session'

app.use(session({
  name: '__Host-session',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    secure: true,           // HTTPS only
    httpOnly: true,         // no JS access
    sameSite: 'lax',
    path: '/',
    maxAge: 1000 * 60 * 60 * 8,  // 8h
    // no `domain` — `__Host-` prefix forbids it
  },
}))

// On login: regenerate the session ID
req.session.regenerate(err => {
  if (err) return next(err)
  req.session.userId = user.id
  req.session.save(() => res.redirect('/dashboard'))
})
```

For a raw cookie (not a session library):

```js
res.cookie('csrf', token, { secure: true, httpOnly: false, sameSite: 'strict', path: '/' })
```

`httpOnly` is intentionally `false` for the CSRF token if you're using the double-submit pattern; see `csrf.md`.

### Next.js (App Router)

```ts
import { cookies } from 'next/headers'

export async function login(token: string) {
  cookies().set({
    name: '__Host-session',
    value: token,
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: 60 * 60 * 8,
  })
}
```

For middleware-emitted cookies, set them on the `NextResponse`:

```ts
const res = NextResponse.next()
res.cookies.set('__Host-session', token, { secure: true, httpOnly: true, sameSite: 'lax', path: '/' })
```

### Django

```py
# settings.py
SESSION_COOKIE_NAME = '__Host-sessionid'
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'   # 'Strict' for admin-only sites
SESSION_COOKIE_PATH = '/'
SESSION_COOKIE_DOMAIN = None      # do NOT set — __Host- forbids it
SESSION_COOKIE_AGE = 60 * 60 * 8

CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = False      # double-submit needs JS access
CSRF_COOKIE_SAMESITE = 'Lax'

# Rotate session on login:
from django.contrib.auth.signals import user_logged_in
def rotate_session(sender, user, request, **kw):
    request.session.cycle_key()
user_logged_in.connect(rotate_session)
```

### Flask

```py
from flask import Flask

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_NAME='__Host-session',
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)

# Rotate on login using flask-login:
from flask_login import login_user
login_user(user, fresh=True)   # writes a new session ID
```

### FastAPI

FastAPI/Starlette use `SessionMiddleware`:

```py
from starlette.middleware.sessions import SessionMiddleware

app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ['SESSION_SECRET'],
    session_cookie='__Host-session',
    https_only=True,
    same_site='lax',
    max_age=60 * 60 * 8,
    path='/',
)
# httponly is set by Starlette by default
```

For raw cookies on a response:

```py
from fastapi import Response
@app.post('/login')
def login(resp: Response):
    resp.set_cookie('__Host-session', value=token, secure=True, httponly=True,
                    samesite='lax', path='/', max_age=60*60*8)
```

### Rails

```ruby
# config/application.rb
config.session_store :cookie_store,
  key: '__Host-session',
  secure: true,
  httponly: true,
  same_site: :lax,
  path: '/',
  expire_after: 8.hours

# Rotate on login (in your auth controller):
reset_session
session[:user_id] = user.id
```

### Spring

```java
@Bean
SecurityFilterChain sec(HttpSecurity http) throws Exception {
  http
    .sessionManagement(s -> s
      .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
      .sessionFixation(f -> f.migrateSession())   // rotate session id on auth
    );
  return http.build();
}

@Bean
public CookieSerializer cookieSerializer() {
  DefaultCookieSerializer serializer = new DefaultCookieSerializer();
  serializer.setCookieName("__Host-session");
  serializer.setUseSecureCookie(true);
  serializer.setUseHttpOnlyCookie(true);
  serializer.setSameSite("Lax");
  serializer.setCookiePath("/");
  return serializer;
}
```

### Static sites

A pure static site doesn't set cookies server-side. If you do anything client-side that creates cookies (e.g. analytics consent), keep them off `document.cookie` for anything sensitive and prefer `localStorage` only for non-sensitive UI state. Real auth requires a backend.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- **Session cookie missing `HttpOnly`** on a site with any user-generated content surface → **P1** (matches `no-insecure-cookie-session`). One XSS → full account takeover.
- **Session cookie missing `Secure`** on an HTTPS-only site → **P1** (network sniffer trivially steals the session).
- **`SameSite=None` without `Secure`** → **P2** (matches `no-samesite-none-without-secure`). Modern browsers reject; older ones leak.
- **No `SameSite` set at all** on a session cookie on a site that exposes any state-changing endpoint without separate CSRF protection → **P2** (default-browser variance).
- **`Domain=.example.com` on a session cookie** with multiple uncontrolled subdomains → **P2** (subdomain XSS → session theft).
- **Session ID not rotated on login** → **P2** (session fixation).
- **CSRF cookie missing `Secure` / `SameSite`** → **P2** (weakens the double-submit pattern).
- **Marketing-only cookie without these attributes** → **P3** (hardening gap; promote if it carries any auth context).

## References

- OWASP: [Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), [Cookies Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.html)
- CWE: [CWE-614 Sensitive Cookie Without Secure Flag](https://cwe.mitre.org/data/definitions/614.html), [CWE-1004 Sensitive Cookie Without HttpOnly](https://cwe.mitre.org/data/definitions/1004.html), [CWE-1275 SameSite Misconfig](https://cwe.mitre.org/data/definitions/1275.html), [CWE-384 Session Fixation](https://cwe.mitre.org/data/definitions/384.html)
- RFC: [RFC 6265bis (Cookies)](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)
- MDN: [Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie), [SameSite cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite), [Cookie prefixes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#cookie_prefixes)
