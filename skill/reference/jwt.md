# JSON Web Tokens (JWT)

## What it is

A JWT is three base64url-encoded segments — `header.payload.signature` — that carry claims (user ID, expiry, roles) the server can verify without consulting a database. They're convenient because they're stateless, and dangerous because the verification surface is wider than people expect: the *token itself* tells the verifier which algorithm to use, which key to look up, who the issuer is, and when it expires. Get any one of those wrong and you're vulnerable to algorithm confusion, key confusion, or forged-issuer attacks. JWTs are a fine choice for short-lived API access tokens; they're a poor choice for long-lived sessions where revocation matters (use opaque cookies for that — see `cookies.md`).

## How it fails

- **`alg: none`** — The header claims `{"alg":"none"}` and the signature segment is empty. Input: attacker forges `{"sub":"admin"}` and a blank signature → outcome: a naive verifier that calls `jwt.decode()` and trusts the payload accepts it. Classic.
- **Algorithm confusion (HS256 vs RS256)** — Server uses RS256 with a public key in production. Attacker grabs the public key (it's public!), forges a token with `alg: HS256`, signs it with the public key as the HMAC secret. Input: forged HS256 token → outcome: server's `jwt.verify(token, publicKey)` happily verifies it as HMAC with that "secret".
- **`kid` traversal / SQL injection** — `kid` header is used to look up a key; the server interpolates it into a file path or DB query. Input: `kid: "../../../dev/null"` → outcome: verifier reads `/dev/null` (empty file) and treats anything as valid, OR `kid: "1 OR 1=1"` → SQL injection in key lookup.
- **`jku` / `x5u` pointer** — Some libraries allow `jku` or `x5u` headers to reference a key from a URL. Input: `jku: "https://evil.com/jwks.json"` → outcome: server fetches the attacker's keys and verifies against those.
- **Missing `exp` check** — Token has `exp` claim; library decodes without verifying it (or has clock skew set to forever). Input: a stolen token from 6 months ago → outcome: still valid.
- **Refresh token = access token** — Same JWT used for both, indefinite lifetime, no rotation. Input: any XSS that grabs `localStorage` → outcome: permanent account takeover.
- **`localStorage` storage** — Library docs say "store the JWT in `localStorage`". Input: any XSS sink reads it. Outcome: token exfiltration; no `HttpOnly` to protect it.
- **No signature on the relevant claim** — JWT signs `{sub, exp, iat}` but role/permissions are looked up by ID after the fact. Then a separate code path mutates roles without invalidating outstanding tokens. Input: token issued before downgrade → outcome: post-demotion privileges retained until the token expires.
- **Symmetric secret in client-side JS** — Server uses HS256; the secret is also in the client bundle. Input: `view-source` → outcome: attacker forges any token.

## How to detect

**Static (source review):**

```sh
rg -n "jwt\\.(sign|verify|decode)|jsonwebtoken|jose|pyjwt|python-jose|java-jwt|jjwt|jwt\\.io" \
   --type-add 'web:*.{js,ts,py,rb,java,kt,go}' --type web
```

Critical banned patterns (see `SECURITY.md`):

- **`no-jwt-none-alg`** — any literal `'none'` / `'None'` / `'NONE'` in the algorithm position is an instant P0.
- **`no-jwt-verify-without-algorithms`** — `jwt.verify(token, key)` without an explicit `algorithms: [...]` whitelist is a P0.

Other things to flag:

- `jwt.decode(...)` without a subsequent `jwt.verify(...)` — `decode` is parse-only, it doesn't check the signature.
- Hard-coded secrets (`'mysecret'`, `'changeme'`, `'dev'`).
- Symmetric secrets shorter than 32 bytes for HS256, 48 for HS384, 64 for HS512.
- Library calls that pass `verify_signature: False`.
- `kid` value interpolated into a path or SQL string.
- Refresh-token logic that does NOT rotate on each use, or doesn't invalidate the prior token.
- Tokens being stored in `localStorage` / `sessionStorage` (any place a JS XSS sink can read).
- `algorithms` whitelist with more than one algorithm — usually means the dev added both HS256 and RS256, the worst case for algorithm confusion.

**Live (probe — requires probe-auth):**

We don't ship a JWT scanner. For a manual sniff test, capture a token in the browser's network panel and inspect it:

```sh
echo "<token>" | cut -d. -f1 | base64 -d | jq
echo "<token>" | cut -d. -f2 | base64 -d | jq
```

Things to spot in the header (`.0`):

- `"alg": "none"` — instant P0.
- `"alg": "HS256"` on a system that should be RS256 (or vice-versa) — investigate for algorithm confusion.
- `"jku"` or `"x5u"` pointing to an external URL — investigate the verifier.
- `"kid"` with traversal or injection characters.

Things to spot in the payload (`.1`):

- Missing `exp` (no expiry).
- `exp` far in the future (months/years).
- Tokens that re-use the same signature across users (key reuse).

## How to fix

Canonical pattern:

- **Short-lived access tokens (15 min)** signed with **RS256** (asymmetric) or **EdDSA** (Ed25519). Public key on verifiers, private key on the issuer only.
- **Refresh tokens** that are **opaque** (random 256-bit), stored in DB with `revoked_at`, set in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Rotate on every use.
- **Verify with an explicit `algorithms: [...]` whitelist** — never the default.
- **Verify `iss`, `aud`, `exp`, `nbf`** on every request.
- **Never store JWTs in `localStorage`** — XSS reads it. `HttpOnly` cookies for browser clients; `Authorization: Bearer` headers for native/mobile/server-to-server.
- **Maintain a revocation list** (Redis set keyed by `jti`) for the access token, even if it's "stateless" — fully stateless is a footgun.

### Express

```js
import jwt from 'jsonwebtoken'
import fs from 'node:fs'

const PUB = fs.readFileSync('keys/jwt.pub.pem')
const PRIV = fs.readFileSync('keys/jwt.key.pem')

// Sign — issuer
function issueAccess(user) {
  return jwt.sign(
    { sub: user.id, roles: user.roles },
    PRIV,
    { algorithm: 'RS256', expiresIn: '15m', issuer: 'https://app.example.com', audience: 'api', jwtid: crypto.randomUUID() }
  )
}

// Verify — every API request
function requireAccess(req, res, next) {
  const auth = req.headers.authorization || ''
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null
  if (!token) return res.status(401).end()
  try {
    const payload = jwt.verify(token, PUB, {
      algorithms: ['RS256'],              // <-- explicit; never omit
      issuer: 'https://app.example.com',
      audience: 'api',
    })
    if (revocationSet.has(payload.jti)) return res.status(401).end()
    req.user = payload
    next()
  } catch { return res.status(401).end() }
}
```

**Banned**:

```js
jwt.verify(token, PUB)                              // no algorithms list — matches no-jwt-verify-without-algorithms
jwt.verify(token, secret, { algorithms: ['none'] }) // matches no-jwt-none-alg
const payload = jwt.decode(token)                   // DECODE != verify
```

### Next.js

```ts
// app/lib/jwt.ts
import { jwtVerify, SignJWT } from 'jose'
const PUB = await jose.importSPKI(process.env.JWT_PUBLIC_PEM!, 'RS256')
const PRIV = await jose.importPKCS8(process.env.JWT_PRIVATE_PEM!, 'RS256')

export async function issueAccess(user) {
  return new SignJWT({ sub: user.id, roles: user.roles })
    .setProtectedHeader({ alg: 'RS256', kid: 'v1' })
    .setIssuer('https://app.example.com').setAudience('api')
    .setExpirationTime('15m').setJti(crypto.randomUUID())
    .sign(PRIV)
}

export async function verifyAccess(token: string) {
  const { payload } = await jwtVerify(token, PUB, {
    algorithms: ['RS256'],
    issuer: 'https://app.example.com',
    audience: 'api',
  })
  return payload
}
```

### Django

```py
# pip install pyjwt[crypto]
import jwt
from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_pem_private_key

with open('keys/jwt.pub.pem','rb') as f: PUB  = load_pem_public_key(f.read())
with open('keys/jwt.key.pem','rb') as f: PRIV = load_pem_private_key(f.read(), password=None)

def issue_access(user):
    return jwt.encode(
        {'sub': user.id, 'roles': list(user.roles), 'jti': str(uuid.uuid4()),
         'iss': 'https://app.example.com', 'aud': 'api',
         'iat': int(time.time()), 'exp': int(time.time()) + 900},
        PRIV, algorithm='RS256'
    )

def verify_access(token):
    return jwt.decode(
        token, PUB,
        algorithms=['RS256'],
        issuer='https://app.example.com', audience='api',
        options={'require': ['exp','iat','iss','aud','sub','jti']},
    )
```

### Flask

Same `pyjwt` pattern as Django. Wrap in a `before_request` or a decorator:

```py
from functools import wraps
from flask import request, abort, g

def require_jwt(fn):
    @wraps(fn)
    def inner(*a, **kw):
        auth = request.headers.get('Authorization','')
        if not auth.startswith('Bearer '): abort(401)
        try:
            payload = jwt.decode(auth.removeprefix('Bearer '), PUB,
                                 algorithms=['RS256'], audience='api',
                                 issuer='https://app.example.com')
        except jwt.PyJWTError: abort(401)
        if revoked(payload['jti']): abort(401)
        g.user = payload
        return fn(*a, **kw)
    return inner
```

### FastAPI

```py
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt

bearer = HTTPBearer()
def require_access(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    try:
        payload = jwt.decode(creds.credentials, PUB,
                             algorithms=['RS256'],
                             issuer='https://app.example.com', audience='api')
    except jwt.PyJWTError as e:
        raise HTTPException(401, str(e))
    if revoked(payload['jti']): raise HTTPException(401)
    return payload
```

### Rails (`jwt` gem)

```ruby
PUB  = OpenSSL::PKey.read(File.read('keys/jwt.pub.pem'))
PRIV = OpenSSL::PKey.read(File.read('keys/jwt.key.pem'))

def issue_access(user)
  JWT.encode(
    { sub: user.id, roles: user.roles, jti: SecureRandom.uuid,
      iss: 'https://app.example.com', aud: 'api',
      iat: Time.now.to_i, exp: Time.now.to_i + 900 },
    PRIV, 'RS256'
  )
end

def verify_access(token)
  payload, _header = JWT.decode(token, PUB, true, {
    algorithm: 'RS256', verify_iss: true, iss: 'https://app.example.com',
    verify_aud: true, aud: 'api', verify_iat: true,
  })
  raise 'revoked' if Rails.cache.exist?("revoked:jti:#{payload['jti']}")
  payload
end
```

### Spring (jjwt)

```java
@Bean
JwtParser parser(@Value("classpath:keys/jwt.pub.pem") Resource pub) throws Exception {
  PublicKey key = loadPublicKey(pub.getInputStream());
  return Jwts.parserBuilder()
    .setSigningKey(key)
    .requireIssuer("https://app.example.com")
    .requireAudience("api")
    .build();   // jjwt 0.11+: explicit algorithm whitelist via .setSigningKey of correct type
}

public Claims verify(String token) {
  Jws<Claims> jws = parser.parseClaimsJws(token);
  // jjwt rejects 'none' by default and validates against the configured key type.
  if (!"RS256".equals(jws.getHeader().getAlgorithm()))
    throw new SecurityException("unexpected alg");
  return jws.getBody();
}
```

### Refresh tokens — opaque, rotating, server-tracked

```js
// Express, opaque refresh token
async function issueRefresh(userId, sessionId) {
  const token = crypto.randomBytes(32).toString('base64url')
  const hash = await argon2.hash(token)
  await db.refreshToken.create({
    data: { sessionId, hashedToken: hash, expiresAt: addDays(new Date(), 30) }
  })
  return token
}

async function rotateRefresh(presentedToken, sessionId) {
  const row = await db.refreshToken.findFirst({ where: { sessionId, revokedAt: null } })
  if (!row) throw new Error('no session')
  const ok = await argon2.verify(row.hashedToken, presentedToken)
  if (!ok) {
    // Possible re-use of a stolen token → revoke entire family
    await db.refreshToken.updateMany({ where: { sessionId }, data: { revokedAt: new Date() } })
    throw new Error('token reused; session revoked')
  }
  await db.refreshToken.update({ where: { id: row.id }, data: { revokedAt: new Date() } })
  return issueRefresh(row.userId, sessionId)
}
```

Set the refresh token as an `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/auth/refresh` cookie. See `cookies.md`.

### Storage rules

- **Web SPA**: refresh token in `HttpOnly` cookie; access token kept in memory (not `localStorage`). On reload, call `/auth/refresh` to get a new access token.
- **Server-to-server**: access token in `Authorization: Bearer` header. No client storage.
- **Mobile/native**: refresh in the platform secure store (Keychain on iOS, Keystore on Android, EncryptedSharedPreferences for older Android); access in memory.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- **`alg: none` accepted by the verifier** → **P0** (matches `no-jwt-none-alg`). Forges any token in seconds.
- **`jwt.verify` without an `algorithms:` whitelist** → **P0** (matches `no-jwt-verify-without-algorithms`). Algorithm confusion → full token forgery.
- **`kid` traversal or injection in key lookup** → **P0**.
- **`jku` / `x5u` followed without an allow-list of issuer URLs** → **P0**.
- **Symmetric secret in client-side JS or repo** → **P0**.
- **No `exp` enforced** → **P1** (token stays valid forever; theft is permanent compromise).
- **Refresh = access (same token, indefinite lifetime, no rotation)** → **P1**.
- **JWT stored in `localStorage`** → **P1** (XSS lifts it; the rest of your hardening doesn't matter).
- **No revocation mechanism (post-password-reset, post-logout)** → **P1**.
- **Refresh tokens not rotated on use, or no reuse detection** → **P2**.
- **Multiple algorithms allowed in `algorithms` whitelist** → **P2** (smells like algorithm confusion is one mistake away).

## References

- OWASP: [JWT Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html), [JWT for Java](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- CWE: [CWE-345 Insufficient Verification of Data Authenticity](https://cwe.mitre.org/data/definitions/345.html), [CWE-347 Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html), [CWE-322 Key Exchange without Entity Authentication](https://cwe.mitre.org/data/definitions/322.html)
- RFC: [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519), [RFC 7515 — JWS](https://datatracker.ietf.org/doc/html/rfc7515), [RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- NIST: [SP 800-131A Rev. 2](https://csrc.nist.gov/publications/detail/sp/800-131a/rev-2/final) (algorithm strength)
- Tools: [jwt.io](https://jwt.io/) for decoding (never paste production tokens), [jwt_tool](https://github.com/ticarpi/jwt_tool) for offline attack testing
- Companion docs: [auth.md](auth.md), [oauth.md](oauth.md), [cookies.md](cookies.md)
