# OAuth 2.0 / OIDC

## What it is

OAuth 2.0 is the protocol that lets a user delegate access to their account on one service (Google, GitHub, your SSO IdP) to another application without sharing the password. OpenID Connect (OIDC) is an authentication layer on top of OAuth that adds an ID token — a JWT describing who the user is. For a modern web or mobile app, the right shape is the **Authorization Code flow with PKCE**, an explicit `state` parameter, exact `redirect_uri` matching, and validation of the ID token's signature, `iss`, `aud`, `nonce`, and `exp`. Everything else — implicit flow, ROPC (Resource Owner Password Credentials), bearer tokens in URL fragments — is either deprecated or unsafe for new code. Don't roll your own OAuth client; use a library that does PKCE and state by default.

## How it fails

- **Open redirect via `redirect_uri`** — `redirect_uri` accepted as any URL the client suggests, or matched via `startswith` against a whitelist. Input: attacker constructs `?redirect_uri=https://app.example.com.attacker.com/cb` → outcome: auth code lands on attacker's domain; attacker exchanges it for tokens.
- **Missing `state` (CSRF on the callback)** — Input: attacker initiates an OAuth flow with **their own** account at the IdP, gets a `code`, tricks the victim into hitting `/cb?code=<attacker_code>` → outcome: victim's app session is now linked to the attacker's IdP account. The attacker can then read/write the victim's app data on their own account.
- **No PKCE on a public client** — Input: attacker intercepts the redirect (URL handler hijack on mobile, browser extension) and captures `code` → outcome: with no PKCE verifier, the attacker exchanges the code for tokens.
- **Implicit flow returning tokens in URL fragment** — Input: any browser plugin, history sync, referrer leak → outcome: tokens land in places they shouldn't.
- **`code` reuse** — Authorization codes are supposed to be single-use. Input: a server that doesn't enforce this → outcome: replay attacks if a code leaks once.
- **`nonce` not verified on the ID token** — Input: attacker replays an old (still-signed) ID token from a different session → outcome: server accepts it, links the wrong user.
- **`aud` and `iss` not verified on the ID token** — Input: attacker presents a valid token issued by *some other* application that uses the same IdP → outcome: token forging.
- **JWKS endpoint not pinned / fetched over plaintext** — Input: MITM the JWKS fetch → outcome: attacker controls the keys the verifier trusts.
- **Token endpoint allows `client_secret` in URL** — Input: `?client_secret=...` in a `POST` query string → outcome: secret in nginx access logs, browser history (if it ever runs in a browser), cloud-provider logs.
- **OIDC `iss` discovery via `WebFinger` accepted from arbitrary issuers** — Input: attacker-controlled `iss` claim points the client at the attacker's discovery doc → outcome: full IdP impersonation.
- **`prompt=none` SSO accepts any session** — Input: attacker who already logged in to the IdP as themselves can silently link → outcome: account takeover via the IdP linking flow.

## How to detect

**Static (source review):**

```sh
rg -n "oauth|openid|oidc|authorize|redirect_uri|client_secret|client_id|jwks|/callback|/cb" \
   --type-add 'web:*.{js,ts,py,rb,java,kt,go,toml,yml,yaml,json}' --type web
```

Things to flag:

- **`redirect_uri` registered with wildcards** at the IdP (`https://app.example.com/*`). Should be **exact full URLs**.
- **`startswith` / regex matching** of `redirect_uri` on either the IdP or the client. Should be exact equality.
- **`response_type=token`** (implicit flow). Should be `response_type=code` for everything modern.
- **`response_type=token id_token`** (hybrid with token in fragment). Same risk as implicit.
- **`grant_type=password`** (Resource Owner Password Credentials). Deprecated.
- **No `code_verifier` in the token-exchange call** (no PKCE).
- **No `state` query param generation** before the redirect to the IdP.
- **`nonce` not generated and not verified** in the ID token.
- **`jwt.decode(id_token)` instead of `jwt.verify` with the IdP's JWKS** — see `jwt.md`.
- **`client_secret` in browser-side bundle** — `process.env.OAUTH_SECRET` shipped to the client.
- **Discovery URL constructed from user input** — `https://${issuer}/.well-known/openid-configuration`.
- **Hand-rolled OAuth implementation** — almost always wrong. Prefer `passport-google-oauth20`, `next-auth` / `authjs`, `authlib`, `oauthlib`, `omniauth`, `spring-security-oauth2`.

**Live (probe — requires probe-auth):**

- Inspect the `/.well-known/openid-configuration` of any IdP you're integrating with. Confirm `authorization_endpoint` / `token_endpoint` use HTTPS, `subject_types_supported` includes what your code expects, `id_token_signing_alg_values_supported` matches what your verifier accepts.
- Capture the auth URL via browser devtools when initiating a flow. Confirm:
  - `response_type=code` (not `token`).
  - `code_challenge` and `code_challenge_method=S256` are present (PKCE).
  - `state` is present and entropy-rich (≥128 bits of random).
  - `nonce` is present.
  - `redirect_uri` matches exactly what the IdP has registered.

## How to fix

Canonical shape:

1. **Use Authorization Code + PKCE** for every flow, every client type. Even confidential server-side clients should add PKCE — it's free.
2. **Generate `state` and `nonce`** per-flow, bind them to the user's session (server-side store keyed by session ID), and verify them on callback.
3. **Exact-match `redirect_uri`** on both client and IdP. No prefix, no regex, no wildcards.
4. **Verify the ID token** as a JWT (see `jwt.md`): signature via JWKS, `iss`, `aud`, `nonce`, `exp`, `iat`, `nbf`.
5. **Server-side token-exchange** — the `client_secret` lives only on the backend. SPA → backend exchanges the `code`.
6. **Use a library**, not your own code.

### Express (`passport-google-oauth20` + PKCE; or `openid-client`)

```js
import { Issuer, generators } from 'openid-client'

const issuer = await Issuer.discover('https://accounts.google.com')
const client = new issuer.Client({
  client_id: process.env.GOOGLE_CLIENT_ID,
  client_secret: process.env.GOOGLE_CLIENT_SECRET,
  redirect_uris: ['https://app.example.com/auth/google/cb'],   // EXACT
  response_types: ['code'],
})

app.get('/auth/google', (req, res) => {
  const code_verifier = generators.codeVerifier()
  const code_challenge = generators.codeChallenge(code_verifier)
  const state = generators.state()
  const nonce = generators.nonce()
  req.session.oauth = { code_verifier, state, nonce }
  res.redirect(client.authorizationUrl({
    scope: 'openid email profile',
    state, nonce,
    code_challenge, code_challenge_method: 'S256',
  }))
})

app.get('/auth/google/cb', async (req, res) => {
  const { code_verifier, state, nonce } = req.session.oauth || {}
  delete req.session.oauth
  const params = client.callbackParams(req)
  try {
    const tokenSet = await client.callback(
      'https://app.example.com/auth/google/cb',
      params,
      { code_verifier, state, nonce }   // openid-client verifies all three
    )
    const claims = tokenSet.claims()   // signature + iss + aud + exp + nonce verified
    // ...issue your app's session
  } catch (e) { return res.status(401).end() }
})
```

### Next.js (`next-auth` / Auth.js)

```ts
// app/api/auth/[...nextauth]/route.ts
import NextAuth from 'next-auth'
import Google from 'next-auth/providers/google'

const handler = NextAuth({
  providers: [
    Google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
      // Auth.js does PKCE + state + nonce by default for Google/Auth0/etc.
      checks: ['pkce', 'state', 'nonce'],
    }),
  ],
  session: { strategy: 'database' },   // server-side, revocable
  callbacks: {
    async signIn({ account, profile }) {
      if (!profile?.email_verified) return false
      return true
    },
  },
})
export { handler as GET, handler as POST }
```

`checks: ['pkce', 'state', 'nonce']` is the right defensive default even though Auth.js defaults to them for most providers — be explicit.

### Django (`mozilla-django-oidc` or `authlib`)

```py
# settings.py
OIDC_RP_CLIENT_ID = os.environ['OIDC_CLIENT_ID']
OIDC_RP_CLIENT_SECRET = os.environ['OIDC_CLIENT_SECRET']
OIDC_OP_AUTHORIZATION_ENDPOINT = 'https://idp.example.com/authorize'
OIDC_OP_TOKEN_ENDPOINT = 'https://idp.example.com/token'
OIDC_OP_USER_ENDPOINT = 'https://idp.example.com/userinfo'
OIDC_OP_JWKS_ENDPOINT = 'https://idp.example.com/.well-known/jwks.json'
OIDC_RP_SIGN_ALGO = 'RS256'
OIDC_USE_NONCE = True
OIDC_USE_PKCE = True
LOGIN_REDIRECT_URL = '/'
AUTHENTICATION_BACKENDS = ['mozilla_django_oidc.auth.OIDCAuthenticationBackend']
```

```py
# urls.py
urlpatterns += [path('oidc/', include('mozilla_django_oidc.urls'))]
```

### Flask (`authlib`)

```py
from authlib.integrations.flask_client import OAuth

oauth = OAuth(app)
oauth.register(
    name='google',
    client_id=os.environ['GOOGLE_CLIENT_ID'],
    client_secret=os.environ['GOOGLE_CLIENT_SECRET'],
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile', 'code_challenge_method': 'S256'},
)

@app.route('/auth/google')
def login():
    nonce = secrets.token_urlsafe(16)
    session['nonce'] = nonce
    return oauth.google.authorize_redirect(url_for('cb', _external=True), nonce=nonce)

@app.route('/auth/google/cb')
def cb():
    token = oauth.google.authorize_access_token()
    userinfo = oauth.google.parse_id_token(token, nonce=session.pop('nonce', None))
    # userinfo dict is verified (signature + iss + aud + nonce + exp)
```

### FastAPI (`authlib` or `fastapi-sso`)

Same `authlib` pattern as Flask. Reads/writes the verifier and state on a Starlette session — make sure session middleware is configured with a real secret (see `cookies.md`).

### Rails (`omniauth-google-oauth2`)

```ruby
# Gemfile
gem 'omniauth-google-oauth2'
gem 'omniauth-rails_csrf_protection'   # add CSRF protection to OmniAuth callbacks

# config/initializers/omniauth.rb
Rails.application.config.middleware.use OmniAuth::Builder do
  provider :google_oauth2, ENV['GOOGLE_CLIENT_ID'], ENV['GOOGLE_CLIENT_SECRET'], {
    scope: 'email profile',
    prompt: 'consent',
    pkce: true,
  }
end

# Controller
def google
  auth = request.env['omniauth.auth']
  raise 'unverified' unless auth.info.email_verified
  # auth.info — verified
end
```

### Spring (`spring-security-oauth2-client`)

```yaml
# application.yml
spring:
  security:
    oauth2:
      client:
        registration:
          google:
            client-id: ${GOOGLE_CLIENT_ID}
            client-secret: ${GOOGLE_CLIENT_SECRET}
            redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
            scope: openid, profile, email
            authorization-grant-type: authorization_code
            client-authentication-method: client_secret_basic
        provider:
          google:
            issuer-uri: https://accounts.google.com
```

Spring's default OIDC client validates `iss`, `aud`, `nonce`, signature, and `exp`. PKCE is enabled by default for public clients; flip it on for confidential too:

```java
@Bean
OAuth2AuthorizationRequestResolver pkceResolver(ClientRegistrationRepository clients) {
  DefaultOAuth2AuthorizationRequestResolver r =
    new DefaultOAuth2AuthorizationRequestResolver(clients, "/oauth2/authorization");
  r.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
  return r;
}
```

### Static sites / SPAs

A pure SPA cannot safely hold a `client_secret`. Two patterns:

1. **Backend for Frontend (BFF)** — the static SPA never sees the OAuth flow. The user clicks "Sign in" → SPA redirects to a backend route → backend runs the full OAuth code+PKCE flow and issues an `HttpOnly` session cookie. The SPA only ever has a session cookie; it never sees tokens. This is the modern standard for browser apps.
2. **Public-client + PKCE + short-lived tokens** — the SPA does PKCE; no `client_secret`. The IdP must support public clients. Tokens are held in memory only (not `localStorage`). Refresh tokens, if used, go in an `HttpOnly` cookie via a tiny serverless endpoint. Riskier than BFF.

Don't fall back to implicit flow because "we don't have a backend." Use a tiny serverless function (Vercel, Netlify, Cloudflare Workers) as the BFF endpoint.

### Provider-side hardening — register redirect URIs correctly

At the IdP (Google Cloud Console, Auth0, Okta, etc.):

- Register **every** exact full URL you'll redirect to. `https://app.example.com/auth/google/cb`, `https://staging.example.com/auth/google/cb`, `http://localhost:3000/auth/google/cb`.
- **Never** register `https://app.example.com/` and rely on suffix-matching the `code` path.
- For mobile, use **`https://` universal links** with verified domain bindings (iOS Associated Domains, Android App Links). Avoid `app://custom-scheme` for new flows — schemes are hijackable.
- Rotate `client_secret` quarterly. Watch for it appearing in git history.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- **Open redirect on the OAuth `redirect_uri`** (wildcard / `startswith` match) → **P0** (auth code theft chains to full account takeover).
- **No `state` parameter** on the authorization request → **P1** (CSRF on the callback; account-linking takeover).
- **No PKCE on a public client (SPA, mobile)** → **P1** (auth code interception → full token grant).
- **No PKCE on a confidential client** → **P2** (defense-in-depth gap).
- **Implicit flow (`response_type=token`)** → **P1** (tokens in URL fragments leak everywhere).
- **ROPC (`grant_type=password`)** → **P1** (defeats SSO benefits, passes the password through your app).
- **Hand-rolled token validation that skips `iss` / `aud` / `nonce`** → **P0** (token forgery).
- **`client_secret` in client-side bundle** → **P0**.
- **JWKS fetched over HTTP, or pinned to a single key without rotation handling** → **P2** for HTTP, **P3** for pinning without rotation handling.
- **`prompt=none` SSO without binding to existing session** → **P2** (silent account linking risk).
- **Discovery URL constructed from user input** → **P1** (IdP impersonation).
- **Tokens stored in `localStorage`** → **P1** (cross-references `jwt.md`).

## References

- OWASP: [OAuth 2.0 Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html), [OIDC for browser SPAs (BFF)](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- CWE: [CWE-345 Insufficient Verification of Data Authenticity](https://cwe.mitre.org/data/definitions/345.html), [CWE-601 Open Redirect](https://cwe.mitre.org/data/definitions/601.html), [CWE-352 CSRF](https://cwe.mitre.org/data/definitions/352.html)
- RFC: [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749), [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636), [RFC 8252 — OAuth 2.0 for Native Apps](https://datatracker.ietf.org/doc/html/rfc8252), [OAuth 2.0 Security Best Current Practice (draft-ietf-oauth-security-topics)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics), [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- IETF: [OAuth 2.1 draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1) (consolidates BCPs; PKCE mandatory; no implicit; no ROPC)
- Tools: [oauth.tools](https://oauth.tools/) for visualizing flows
- Companion docs: [auth.md](auth.md), [jwt.md](jwt.md), [cookies.md](cookies.md)
