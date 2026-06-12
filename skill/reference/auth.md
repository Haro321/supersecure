# Authentication & Authorization

## What it is

Authentication is *who you are*; authorization is *what you may do*. They use different controls and fail in different ways, so this doc treats them together but keeps the sub-topics separate: **Passwords** (hashing, throttling, recovery), **Sessions** (server-side state, rotation, expiry), **Authorization** (the RBAC/ABAC model and policy enforcement), **IDOR** (the unique sub-class where authentication is fine but authorization is missing at the object level), and **MFA** (a second factor when the first isn't trustworthy enough). JWT and OAuth get their own docs (`jwt.md`, `oauth.md`); session cookies in particular are in `cookies.md`. Read this together with those.

## How it fails

**Passwords**

- **No throttling on login** — Input: an attacker hits `/login` with 1000 username/password pairs per second from a botnet → outcome: credential-stuffing succeeds; reused passwords from any breach are tried unimpeded.
- **Plaintext passwords in DB / weak hash (MD5, SHA-256 unsalted, bcrypt with cost 4)** — Input: SQL injection or backup leak → outcome: rainbow-table reversal in hours, all customers' credentials exposed.
- **Username enumeration** — `/login` returns `User does not exist` vs `Wrong password`; or `/forgot-password` returns `Email sent` vs `No such user`. Input: pseudo-anon attacker tests email list → outcome: confirmed account list for targeted phishing.

**Sessions**

- **Session ID not rotated on login** — Input: attacker plants a known anonymous session ID (via meta-refresh on a phishing page) → outcome: when victim authenticates, the attacker's pre-known ID inherits the session (fixation).
- **Indefinite sessions** — Input: a session created 2 years ago, still valid → outcome: a stolen laptop, an old device that's no longer signed in to anything, an MFA bypass.
- **Concurrent session ignorance** — Input: user resets password after compromise → outcome: attacker's session keeps working (no revocation).

**Authorization**

- **Role-based but not resource-based** — `if user.role == 'admin': ...` everywhere, but the actual question is "does this user own this object?". Input: `GET /invoices/{id}` filters by `id` only → outcome: any logged-in user reads any invoice (this is IDOR; see below).
- **Frontend-only checks** — admin nav is hidden from non-admins; the `/admin/*` API routes don't check the role. Input: `curl -H "Authorization: Bearer ..." /admin/users` → outcome: full admin API surface from a regular account.
- **Default-allow policies** — new endpoint added, the centralized authz check defaulted to "allow if no rule matched". Input: route exists for 24h before a rule is added → outcome: window-of-exposure escalation.

**IDOR (Insecure Direct Object References)**

- **Sequential numeric IDs + filter-by-id** — `GET /api/orders/4523` and `GET /api/orders/4524` both return data; only the ID changed. Input: attacker increments IDs → outcome: full table dump from a single authenticated session. The classic IDOR.
- **UUIDs alone aren't authorization** — attacker doesn't enumerate, but if they intercept a coworker's UUID from a screenshot, they still access the object. Input: leaked UUID → outcome: object access bypasses the org boundary.
- **Mass assignment** — `User.update(req.body)` lets the request body include `is_admin: true`. Input: `POST /api/profile {"name":"x","is_admin":true}` → outcome: privilege escalation by setting a field the form didn't even show.

**MFA**

- **MFA optional, not enforced for sensitive actions** — User has MFA enabled. Input: attacker who phished the password hits `/password-change` without triggering an MFA challenge → outcome: account takeover bypassing MFA entirely.
- **TOTP secret returned to the client in plaintext** — Input: API leaks `totp_secret` to the user → outcome: client-side code can derive future TOTP codes; defeats the purpose if the client is compromised.
- **SMS-only MFA** — Input: SIM swap → outcome: attacker receives the code; full account takeover. NIST has discouraged SMS-only MFA since 2017.
- **Backup codes that don't burn** — Input: user reuses a backup code in two separate sessions → outcome: an old screenshot of backup codes is still good.

## How to detect

**Static (source review):**

```sh
# Find every login/registration/password handler
rg -n "login|signin|signup|register|password|/auth/" -t js -t ts -t py -t rb -t go -t java

# Find places that compare bare passwords (should be hashed at registration, never compared as strings)
rg -n "password\\s*==\\s*['\"`]|password\\s*===" -t js -t ts -t py

# Find role checks
rg -n "is_admin|role\\s*===?|hasRole|requires_role|@admin_required" -t js -t ts -t py -t rb -t java

# Find object lookups that filter by ID only (potential IDOR)
rg -n "findById|find_by_id|get_object_or_404|findOne.*id:\\s*req\\.|where.*id\\s*=\\s*req\\." -t js -t ts -t py -t rb
```

Things to flag:

- Custom hash functions or `crypto.createHash('md5')` / `sha1` / `sha256` for passwords. Real password hashes are `bcrypt`, `argon2id`, or `scrypt`. Anything else is wrong.
- `req.body.role` / `req.body.is_admin` / `req.body.userId` accepted in update endpoints (mass assignment).
- Role checks done in the frontend (hidden nav, disabled buttons) without matching backend enforcement.
- Login responses that branch on user existence (`If user: return 'Wrong password'; else: return 'No such user'`).
- `setInterval` / `setTimeout` based throttling instead of a real rate limiter (`express-rate-limit`, `django-ratelimit`, Redis `INCR` per IP).
- Sessions stored as client-side JWTs without a server-side revocation list — see `jwt.md`.
- TOTP / MFA libs being rolled by hand. Use `otplib`, `pyotp`, `rotp`, `Google Authenticator`-compatible libraries.

**Live (probe — requires probe-auth):**

We don't ship an active auth scanner. Manual checks:

```sh
# Enumeration
curl -s -X POST https://your-origin.example.com/login -d 'email=real@user.com&password=wrong' | rg -i "user|email|exist"
curl -s -X POST https://your-origin.example.com/login -d 'email=nope@nope.com&password=wrong'  | rg -i "user|email|exist"
# The two responses should be identical (same body, same status, same timing).

# IDOR
curl -i -H "Authorization: Bearer $TOKEN" https://your-origin.example.com/api/orders/1
curl -i -H "Authorization: Bearer $TOKEN" https://your-origin.example.com/api/orders/2
# Both should not succeed unless your account owns both.
```

For deeper auth-flow testing (intruder, brute force, IDOR scanning), use Burp or ZAP — explicitly out of scope for this skill per `SECURITY.md`.

## How to fix

### Passwords

Canonical pattern: **`argon2id` (preferred) or `bcrypt` (acceptable)**, never both, never anything else. Pair with login throttling, equal-timing responses, and a recovery flow that issues a single-use, expiring, server-bound token.

#### Express

```js
import argon2 from 'argon2'
import { rateLimit } from 'express-rate-limit'

// Registration
const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 })

// Login
const ok = await argon2.verify(stored.hash, password)
if (!ok) return res.status(401).json({ error: 'Invalid credentials' })

// Throttling — per-IP and per-account
app.use('/login', rateLimit({ windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true }))
```

Always reply with **the same error message** regardless of whether the user exists, the password is wrong, or the account is locked. Same body, same status, same response time (use a fixed-time dummy hash compare when the user doesn't exist).

#### Next.js (App Router, Route Handler)

```ts
import argon2 from 'argon2'
const DUMMY_HASH = '$argon2id$v=19$m=19456,t=2,p=1$dummyfoo...'

export async function POST(req: Request) {
  const { email, password } = await req.json()
  const user = await db.user.findFirst({ where: { email } })
  const hash = user?.hash ?? DUMMY_HASH
  const ok = await argon2.verify(hash, password)
  if (!user || !ok) return Response.json({ error: 'Invalid credentials' }, { status: 401 })
  // ...issue session, return 200
}
```

#### Django

```py
# settings.py
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2PasswordHasher',
]
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 12}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# Throttle on the login view
from django_ratelimit.decorators import ratelimit
@ratelimit(key='post:email', rate='5/m', block=True)
@ratelimit(key='ip', rate='20/m', block=True)
def login_view(request): ...
```

#### Flask

```py
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask_limiter import Limiter

ph = PasswordHasher()
limiter = Limiter(app=app, key_func=lambda: request.remote_addr)

@app.route('/login', methods=['POST'])
@limiter.limit('20/15minutes')
def login():
    try:
        ph.verify(stored_hash, request.form['password'])
    except VerifyMismatchError:
        return jsonify(error='Invalid credentials'), 401
```

#### FastAPI

```py
from argon2 import PasswordHasher
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address

ph = PasswordHasher()
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

@app.post('/login')
@limiter.limit('20/15minutes')
async def login(req: Request, body: LoginIn):
    user = await get_user(body.email)
    try:
        ph.verify(user.hash if user else DUMMY_HASH, body.password)
        if not user: raise HTTPException(401)
    except: raise HTTPException(401, 'Invalid credentials')
    return {'ok': True}
```

#### Rails

```ruby
# Gemfile
gem 'bcrypt'
gem 'rack-attack'

# Model
class User < ApplicationRecord
  has_secure_password   # uses bcrypt; consider rotating to argon2 via the argon2 gem
end

# config/initializers/rack_attack.rb
Rack::Attack.throttle('login/email', limit: 5, period: 1.minute) do |req|
  req.params['email'].downcase.strip if req.path == '/login' && req.post?
end
```

#### Spring

```java
@Bean
PasswordEncoder passwordEncoder() {
  return new Argon2PasswordEncoder(16, 32, 1, 19456, 2);  // saltLength, hashLength, parallelism, memory, iterations
}

@Bean
SecurityFilterChain filter(HttpSecurity http) throws Exception {
  http.formLogin(form -> form.loginPage("/login").permitAll())
      .addFilter(new RateLimitingFilter());  // your impl, or Bucket4j
  return http.build();
}
```

### Sessions

The cookie attributes live in `cookies.md`. Beyond that:

- **Rotate** the session ID on login, MFA completion, privilege escalation, and password change.
- **Expire**: absolute (e.g. 7 days) AND idle (e.g. 30 minutes) timeouts. Whichever fires first wins.
- **Revoke**: on password change, on "sign out all sessions", on suspicious-activity flag.
- **Track**: store an audit row per active session (created_at, last_used, ip, user_agent) so the user can see and revoke them.

#### Express (`express-session`)

```js
import session from 'express-session'
import connectRedis from 'connect-redis'
import { createClient } from 'redis'

const redis = createClient(); await redis.connect()
const RedisStore = connectRedis.default(session)

app.use(session({
  store: new RedisStore({ client: redis, prefix: 'sess:' }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,                    // idle timeout reset on each request
  cookie: { secure: true, httpOnly: true, sameSite: 'lax', maxAge: 30 * 60 * 1000 },
  name: '__Host-session',
}))

// On login:
req.session.regenerate(err => {
  req.session.userId = user.id
  req.session.absoluteExpiry = Date.now() + 7 * 24 * 60 * 60 * 1000
  req.session.save(() => res.json({ ok: true }))
})

// On every request, enforce absolute expiry:
app.use((req, res, next) => {
  if (req.session?.absoluteExpiry && Date.now() > req.session.absoluteExpiry) {
    return req.session.destroy(() => res.status(401).json({ error: 'session expired' }))
  }
  next()
})
```

#### Django

```py
# settings.py
SESSION_ENGINE = 'django.contrib.sessions.backends.cache'
SESSION_COOKIE_AGE = 60 * 30      # idle (set SESSION_SAVE_EVERY_REQUEST = True so it rolls)
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

# Rotate on login (Django does this automatically via login())
from django.contrib.auth import login
login(request, user)              # this calls request.session.cycle_key()
```

For an absolute expiry, store `auth_at` in the session and check on each request via middleware.

#### Flask / FastAPI / Rails

All follow the same pattern: server-side session store (Redis, DB), idle timeout via middleware, absolute timeout via a stored `auth_at`, regenerate on auth state change.

### Authorization (RBAC / ABAC)

Two solid patterns:

- **RBAC** — every user has one or more roles (`admin`, `member`, `viewer`), every endpoint has a required role. Cheap, audits cleanly, breaks down when roles get tangled.
- **ABAC** — policy is a function of attributes: `(user, action, resource) → allow|deny`. Use a policy engine (OPA, Cedar, Oso, Pundit). Heavier, more expressive, scales.

Whichever you pick: **enforce server-side**, **default deny**, **centralize the check** (don't sprinkle `if user.role == 'admin'` across 80 routes).

#### Express

```js
// Tiny RBAC wrapper
function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).end()
    if (!req.user.roles.includes(role)) return res.status(403).end()
    next()
  }
}
app.get('/admin/users', requireAuth, requireRole('admin'), (req, res) => { ... })
```

#### Next.js

In Route Handlers and Server Actions, run the role check at the top before any DB access. If you use middleware for route gating, that gates the *route*, not the *data* — always re-check at the handler.

```ts
import { auth } from '@/lib/auth'
export async function POST(req: Request) {
  const session = await auth()
  if (!session?.user) return new Response(null, { status: 401 })
  if (!session.user.roles.includes('admin')) return new Response(null, { status: 403 })
  // ...
}
```

#### Django

```py
from django.contrib.auth.decorators import login_required, permission_required

@login_required
@permission_required('billing.refund_order', raise_exception=True)
def refund_view(request, order_id): ...

# Object-level check (the bridge from RBAC to IDOR):
order = get_object_or_404(Order, pk=order_id, organization=request.user.organization)
```

#### Flask

```py
from functools import wraps
from flask import abort, request
def role_required(role):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **kw):
            if not current_user.is_authenticated: abort(401)
            if role not in current_user.roles: abort(403)
            return fn(*a, **kw)
        return inner
    return deco

@app.post('/admin/users')
@role_required('admin')
def create_user(): ...
```

#### FastAPI

```py
from fastapi import Depends, HTTPException

def require_role(role: str):
    def checker(user: User = Depends(current_user)):
        if role not in user.roles: raise HTTPException(403)
        return user
    return checker

@app.get('/admin/users')
def list_users(user: User = Depends(require_role('admin'))): ...
```

#### Rails (Pundit pattern)

```ruby
# app/policies/order_policy.rb
class OrderPolicy < ApplicationPolicy
  def show?
    record.organization_id == user.organization_id
  end
  def refund?
    user.role == 'admin' && show?
  end
end

# Controller
def refund
  @order = Order.find(params[:id])
  authorize @order              # raises if not allowed
  # ...
end
```

#### Spring

```java
@PreAuthorize("hasRole('ADMIN') and @orderPolicy.canRefund(authentication, #orderId)")
@PostMapping("/orders/{orderId}/refund")
public void refund(@PathVariable Long orderId) { ... }
```

### IDOR

The fix is always the same: **filter by the user's identity in the query, not in a post-fetch check**. And never trust an ID coming from the request body for ownership.

#### Generic pattern

```sql
SELECT * FROM orders WHERE id = $1 AND organization_id = $2
```

The `organization_id` (or `user_id`, or `tenant_id`) comes from the **session**, not the request.

#### Express

```js
// WRONG
app.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await db.order.findUnique({ where: { id: req.params.id } })
  res.json(order)
})

// RIGHT
app.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await db.order.findFirst({
    where: { id: req.params.id, organizationId: req.user.organizationId },
  })
  if (!order) return res.status(404).end()  // 404 not 403 — don't leak existence
  res.json(order)
})
```

#### Django

```py
# WRONG: get_object_or_404(Order, pk=order_id)
# RIGHT:
order = get_object_or_404(Order, pk=order_id, organization=request.user.organization)
```

#### Rails

```ruby
# WRONG: Order.find(params[:id])
# RIGHT:
current_user.organization.orders.find(params[:id])
```

#### Mass-assignment defense

Don't let request bodies set fields they shouldn't:

- **Express**: explicitly pick fields. `db.user.update({ data: { name: body.name } })`. Never `data: body`.
- **Django**: use `ModelForm` with `fields = ['name']`. Never `Model.objects.create(**request.POST)`.
- **Rails**: `params.require(:user).permit(:name)`. The Pundit `permitted_attributes` extension. Never `User.update(params)`.
- **Spring**: `@JsonView` or explicit DTOs. Never `@RequestBody User user` directly mapped to the entity.
- **FastAPI**: Pydantic models that omit `is_admin`, `role`, `created_at` etc.

### MFA

Canonical pattern: TOTP (RFC 6238) primary + WebAuthn (FIDO2) for high-value accounts + recovery codes (one-time-use, stored hashed).

- **TOTP**: 30-second windows, ±1 step tolerance for clock skew. Store the secret encrypted at rest. Use `pyotp`, `otplib`, `rotp`, or `aerogear-otp-java`.
- **WebAuthn**: phishing-resistant. Library: `@simplewebauthn/server`, `webauthn` (Python), `webauthn-rails-json-rb`.
- **SMS**: discouraged (SIM swap). Use only as a fallback factor with clear warnings, not as the only second factor.
- **Recovery codes**: 10 codes, 8 characters each, base32. Hash each (`argon2id` or `bcrypt`). Mark used after first verification.
- **Step-up auth**: require re-entering MFA for sensitive actions (password change, payment method change, MFA changes themselves).

#### Express

```js
import speakeasy from 'speakeasy'
import qrcode from 'qrcode'

// Enrollment
const secret = speakeasy.generateSecret({ name: `App (${user.email})` })
await db.user.update({ where: { id: user.id }, data: { totpSecret: encrypt(secret.base32) } })
const png = await qrcode.toDataURL(secret.otpauth_url)
// Show png to user; have them verify a code BEFORE marking MFA enabled.

// Verification
const ok = speakeasy.totp.verify({
  secret: decrypt(user.totpSecret), encoding: 'base32',
  token: req.body.code, window: 1,  // ±30s tolerance
})
```

#### Django (`django-otp`)

```py
# settings.py
INSTALLED_APPS += ['django_otp', 'django_otp.plugins.otp_totp', 'django_otp.plugins.otp_static']
MIDDLEWARE += ['django_otp.middleware.OTPMiddleware']

# View
from django_otp.decorators import otp_required
@otp_required
def admin_dashboard(request): ...
```

#### FastAPI

```py
import pyotp
totp = pyotp.TOTP(user.totp_secret)
if not totp.verify(req.code, valid_window=1):
    raise HTTPException(401)
```

#### Rails (`rotp`)

```ruby
class User < ApplicationRecord
  def totp
    ROTP::TOTP.new(otp_secret, issuer: 'App')
  end
end

# Verify
unless user.totp.verify(code, drift_behind: 30)
  return render json: { error: 'invalid_code' }, status: 401
end
```

#### Spring

Use `spring-security-mfa` or `dev.samstevens.totp:totp` library:

```java
TimeProvider timeProvider = new SystemTimeProvider();
CodeGenerator codeGenerator = new DefaultCodeGenerator();
DefaultCodeVerifier verifier = new DefaultCodeVerifier(codeGenerator, timeProvider);
verifier.setTimePeriod(30);
verifier.setAllowedTimePeriodDiscrepancy(1);
boolean ok = verifier.isValidCode(user.getTotpSecret(), code);
```

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

**Authentication**

- **Plaintext or unsalted SHA password storage** → **P0** (whole-table compromise after a single SQL injection or backup leak).
- **Username enumeration on `/login` or `/forgot-password`** → **P2**.
- **No throttling on login** → **P1** (credential stuffing is automated).
- **MFA bypass for sensitive actions** (password change without MFA challenge) → **P0**.

**Sessions**

- **Session not rotated on login (fixation)** → **P2**.
- **No session expiry** → **P2**.
- **No "sign out all sessions" on password change** → **P2**.

**Authorization**

- **Frontend-only role check; backend allows the call** → **P0** (pre-auth or auth-but-elevated; depends on which surface).
- **Backend role check missing on admin API** → **P0**.
- **Authorization implemented but defaults to allow** → **P1**.

**IDOR / mass assignment**

- **Pre-auth IDOR (no login required, can read others' objects)** → **P0**.
- **Authenticated IDOR — any logged-in user can read any other user's data** → **P1**.
- **Mass assignment of `is_admin` / role / org-id** → **P0** (single request → admin).

**MFA**

- **MFA optional but not enforced for high-value accounts (admin, finance)** → **P1**.
- **SMS-only MFA** → **P2** (regulatory drift; promote to **P1** for financial or healthcare apps).
- **Recovery codes that don't burn on use** → **P2**.

## References

- OWASP: [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html), [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), [Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [IDOR](https://owasp.org/www-community/attacks/Insecure_Direct_Object_References), [Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- CWE: [CWE-287 Improper Authentication](https://cwe.mitre.org/data/definitions/287.html), [CWE-307 Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html), [CWE-639 Authorization Bypass Through User-Controlled Key (IDOR)](https://cwe.mitre.org/data/definitions/639.html), [CWE-285 Improper Authorization](https://cwe.mitre.org/data/definitions/285.html), [CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes (mass assignment)](https://cwe.mitre.org/data/definitions/915.html), [CWE-916 Use of Password Hash With Insufficient Computational Effort](https://cwe.mitre.org/data/definitions/916.html)
- NIST: [SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html) (passwords, MFA, session length)
- RFC: [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238), [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)
- Companion docs: [cookies.md](cookies.md), [jwt.md](jwt.md), [oauth.md](oauth.md)
