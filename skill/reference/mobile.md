# Mobile

## What it is

This doc covers the **backend / API surface** that mobile apps talk to — not the in-app code itself. The threat model differs from a browser client in three concrete ways: **the client is not trusted at all** (anyone can reverse-engineer the IPA/APK and pull keys), **transport is not always TLS-pinned** (without pinning, any device on a hostile Wi-Fi can MITM), and **rate limit / abuse signals shift** (a single phone over LTE has a stable identity; per-IP throttling means little).

For full mobile-client review (binary protections, root detection, jailbreak detection, keystore use), see the OWASP MASVS / MSTG — out of scope here.

## How it fails

- **API key shipped in the app binary** — a single `strings | grep AKIA` on the IPA returns prod keys. Apps are public artifacts; treat them as such.
- **`Authorization: Basic <hardcoded creds>`** for a "service account" the app uses — equivalent to publishing the credentials.
- **No cert pinning + no TLS-on-by-default**: an Android Trust Manager set to `ALLOW_ALL_HOSTNAMES` or an iOS `NSAllowsArbitraryLoads`. Anyone on the same Wi-Fi pulls every API call.
- **API trusts client-supplied identity**: app sends `X-User-Id: 42`; backend trusts it. Attacker changes the header to 43 and reads another user's data.
- **API trusts client-supplied price / role / quota**: app POSTs `{ priceCents: 0, role: "admin" }`; backend takes it at face value.
- **Push tokens treated as auth**: the FCM/APNS token identifies a device, not a user; binding `userId` purely from the token's owner is BOLA-shaped.
- **Side-loadable build flags exposed**: a `?debug=1` query param the dev team uses internally bypasses auth.
- **Deep link / universal link redirect**: the app accepts an external link `myapp://callback?next=...` and follows it post-auth → open redirect inside the app.
- **GraphQL endpoint behind the app with introspection on**: easy to map; see `reference/api.md`.

## How to detect

- **Static (source review of the backend)**:
  - Routes that read identity from request body / non-auth header rather than from the session / JWT:
    ```bash
    grep -RE "req\\.headers\\.['\"]x-user-id['\"]|req\\.body\\.userId|request\\.GET\\.get\\(['\"]uid['\"]\\)"
    ```
  - Mass-assignment shapes (see `reference/api.md`) are especially common in mobile-first APIs.
  - Confirm no `dangerouslyAllowBrowser` / hardcoded API keys: run `node skill/scripts/ban-check.mjs` and `node skill/scripts/secret-scan.mjs`.
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Confirm TLS, HSTS, and version on the mobile API host:
    ```bash
    curl -sI "$URL/v1/health" | grep -E "Strict-Transport-Security|Server"
    ```
  - Inspect a known endpoint's response shape (no auth bypass; just verify the field set):
    ```bash
    curl -s -H "Authorization: Bearer $TEST_TOKEN" "$URL/v1/me" | jq 'keys'
    ```

## How to fix

Canonical pattern:

1. **Treat the app as adversarial**. Anything the app sends can be forged.
2. **Identity comes from the bearer token**, not from request body / custom headers. Read `userId` server-side from the validated JWT / session.
3. **No long-lived secrets in the app binary**. The app gets a **short-lived bearer token** from an auth server (OAuth/OIDC PKCE for native apps); the app's "client_id" is public.
4. **Cert pinning** on the app side — the API publishes a pinning policy and rotates with overlap.
5. **Versioning + sunset**: `/v1`, `/v2`. Old versions can be retired on a schedule; clients see `Sunset:` headers in advance.
6. **API expects to be abused**: rate-limit per **user** and per **install** (a server-issued install ID), not per IP. Abuse-detection signals: receipt validation (App Store / Play Store) for purchase endpoints; device-attestation for sensitive flows (DeviceCheck on iOS, Play Integrity on Android).
7. **No client-side authorization**. Buttons-hidden ≠ security; backend enforces every constraint.
8. **Push tokens are notification addresses, not identity**.

### Stack snippets

**Express (mobile API: bearer token, identity from JWT)**:
```js
import jwt from 'jsonwebtoken';
import { jwksClient } from 'jwks-rsa';
const jwks = jwksClient({ jwksUri: process.env.JWKS_URI });
function getKey(header, cb) {
  jwks.getSigningKey(header.kid, (e, k) => cb(e, k && k.getPublicKey()));
}
function auth(req, res, next) {
  const token = (req.headers.authorization ?? '').replace('Bearer ', '');
  jwt.verify(token, getKey, { algorithms: ['RS256'], audience: 'api.example' }, (err, claims) => {
    if (err) return res.status(401).end();
    req.user = { id: claims.sub };
    next();
  });
}

app.get('/v1/me', auth, async (req, res) => {
  res.json(await Users.findById(req.user.id));   // identity from JWT, not from query
});
```

**Next.js (App Router, mobile-friendly bearer auth)**:
```ts
import { verifyBearer } from '@/lib/auth';
export async function GET(req: Request) {
  const claims = await verifyBearer(req);
  if (!claims) return new Response('', { status: 401 });
  return Response.json(await db.user.findUnique({ where: { id: claims.sub } }));
}
```

**Django (DRF + SimpleJWT)**:
```python
REST_FRAMEWORK = {
  'DEFAULT_AUTHENTICATION_CLASSES': ['rest_framework_simplejwt.authentication.JWTAuthentication'],
}
SIMPLE_JWT = {
  'ALGORITHM': 'RS256',
  'SIGNING_KEY': open(os.environ['JWT_PRIVATE_KEY']).read(),
  'VERIFYING_KEY': open(os.environ['JWT_PUBLIC_KEY']).read(),
  'AUDIENCE': 'api.example',
  'ACCESS_TOKEN_LIFETIME': timedelta(minutes=10),
  'REFRESH_TOKEN_LIFETIME': timedelta(days=30),
}
class MeView(APIView):
    def get(self, request):
        return Response(UserSerializer(request.user).data)   # identity from JWT
```

**Flask (`flask-jwt-extended`)**:
```python
from flask_jwt_extended import jwt_required, current_user
@app.get('/v1/me')
@jwt_required()
def me():
    return current_user.to_dict()
```

**FastAPI**:
```python
from fastapi import Depends
async def current_user(token: str = Depends(oauth2_scheme)):
    claims = jwt.decode(token, JWT_PUBKEY, algorithms=['RS256'], audience='api.example')
    return await db.user.get(claims['sub'])
@app.get('/v1/me')
async def me(user=Depends(current_user)):
    return user
```

**Rails (`devise` / `devise-jwt` or `doorkeeper`)**:
```ruby
class V1::MeController < ApplicationController
  before_action :authenticate_user!
  def show; render json: current_user.as_json(only: %i[id email name]); end
end
```

**Spring (resource server with JWT)**:
```java
@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
  http
    .csrf(AbstractHttpConfigurer::disable)               // stateless bearer; CSRF N/A
    .sessionManagement(s -> s.sessionCreationPolicy(STATELESS))
    .oauth2ResourceServer(o -> o.jwt(j -> j.jwkSetUri(jwksUri)))
    .authorizeHttpRequests(a -> a.anyRequest().authenticated());
  return http.build();
}
```

**Cert pinning rotation (server side)**: publish at least **two pin sets** at any time (current + next) so devices can pre-update. Track which clients are still on the old set; ship the app update before retiring.

**App Store / Play receipt validation**: subscription / purchase endpoints validate the receipt with Apple/Google **server-to-server**, not from the device:
```js
// Express
const verifyAppleReceipt = async (receipt) => {
  const res = await fetch('https://buy.itunes.apple.com/verifyReceipt', {
    method: 'POST',
    body: JSON.stringify({ 'receipt-data': receipt, password: APPLE_SHARED_SECRET }),
  });
  return res.json();
};
```

### Static sites

N/A; mobile work assumes a backend.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- API trusts `X-User-Id` / body-supplied identity → **P0** (BOLA across all users).
- Hardcoded prod API key in the app binary → **P0** (rotate; assume distributed).
- Server accepts `priceCents` / `role` from client without server-side validation → **P0**.
- No TLS or `verify=False` on the mobile API host → **P0** (MITM).
- Push token used as identity → **P1** (BOLA-shaped on push-targeted endpoints).
- No cert pinning, otherwise HTTPS + HSTS → **P2** hardening (high-value apps push toward **P1**).
- API version with no sunset header / no deprecation plan → **P3** hygiene.

## References

- OWASP MASVS: <https://mas.owasp.org/MASVS/>
- OWASP: [Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/)
- IETF RFC 8252: [OAuth 2.0 for Native Apps](https://datatracker.ietf.org/doc/html/rfc8252)
- Apple: [Server-side receipt validation](https://developer.apple.com/documentation/appstorereceipts)
- Google: [Play Integrity API](https://developer.android.com/google/play/integrity)
- CWE-639 (BOLA), CWE-798 (hardcoded creds), CWE-295 (improper cert validation).
