# TLS

## What it is

TLS (Transport Layer Security; what people still call "SSL") is the cryptographic envelope around HTTP. A correctly deployed TLS stack guarantees three things: the client is talking to the real server (cert chain), nobody on the wire can read the bytes (cipher suite), and nobody can modify them in flight (AEAD integrity). Production websites should ship TLS 1.3 with modern AEAD cipher suites, automatic certificate renewal (Let's Encrypt, AWS ACM, Cloudflare Origin Certs), and HSTS with preload (see `headers.md`). This doc covers the audit posture; the actual deep cipher/protocol audit lives in **external tools** — `testssl.sh` and SSL Labs are the canonical references and we don't ship our own scanner.

## How it fails

- **Disabled cert verification on the client side** — `rejectUnauthorized: false` (Node), `verify=False` (Python `requests`/`httpx`), `InsecureSkipVerify: true` (Go). Input: any outgoing HTTPS request → outcome: MITM is trivial; any attacker between you and the target swaps a self-signed cert and reads the plaintext.
- **`NODE_TLS_REJECT_UNAUTHORIZED=0` leaks into production** — Input: a debug flag set in dev `.env` makes it into a prod container → outcome: process-wide TLS verification off, every outgoing request MITM-able.
- **Mixed content** — HTTPS page loads `<script src="http://...">` or `<img src="http://...">`. Input: attacker on the network swaps the HTTP asset → outcome: arbitrary JS executes in your origin (`<script>`) or a leaked Referer reveals secrets (`<img>`).
- **Expired or near-expiry certificate** — Input: renewal job silently failed two weeks ago → outcome: browser shows a hard error wall; users learn to click through warnings.
- **Weak protocol version (TLS 1.0, TLS 1.1, SSLv3)** — Input: an old client connects → outcome: POODLE, BEAST, downgrade attacks. PCI explicitly forbids 1.0/1.1 since 2018.
- **Weak cipher suite (RC4, 3DES, CBC-mode AES-without-AEAD)** — Input: lab-equipped attacker → outcome: SWEET32, LUCKY13, BREACH, and friends turn into practical attacks for high-value targets.
- **HSTS missing** — covered in `headers.md`. Same control class — without HSTS the very first request is unprotected. TLS without HSTS is a screen door.
- **Mismatched SAN / CN** — cert was issued for `www.example.com`, served from `example.com`. Input: browser → outcome: hard error. Often missed when migrating a subdomain.
- **Outbound TLS pinned to a single intermediate** — pinning is a footgun if the CA rotates intermediates. Input: CA rotates → outcome: every pinned client breaks.
- **Self-signed cert in production** — Input: real user → outcome: scary browser warning; some users click through; security posture is theatre at best.

## How to detect

**Static (source review):**

```sh
rg -n "rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED|verify\\s*=\\s*False|InsecureSkipVerify|trustAllCerts" \
   --type-add 'web:*.{js,ts,py,rb,go,java,kt,sh,env,yml,yaml}' --type web
```

Banned patterns (matched by `SECURITY.md`):

- `rejectUnauthorized: false` (Node) — see `no-reject-unauthorized-false`.
- `NODE_TLS_REJECT_UNAUTHORIZED=0` anywhere — see `no-node-tls-reject-unauthorized-env`.
- `verify=False` on `requests` / `httpx` / `urllib3` — see `no-python-verify-false`.
- `InsecureSkipVerify: true` on Go's `tls.Config`.
- `TrustManager` Java implementations that override `checkServerTrusted` to no-op.

Other patterns to grep for:

- Hard-coded `http://` URLs to internal services that should be `https://`.
- `<script src="http://`, `<link href="http://`, `<iframe src="http://` (mixed content).
- TLS context built without `minimum_version=TLSv1.2` or higher.

**Live (probe — requires probe-auth):**

We **do not ship a TLS scanner**. The reason: deep TLS analysis (cipher enumeration, certificate chain validation, key strength, OCSP stapling, downgrade testing) is a solved problem better handled by purpose-built tools:

- **`testssl.sh`** — the gold standard offline scanner. Pulls the full audit into a terminal/JSON report.

  ```sh
  testssl.sh https://your-origin.example.com
  testssl.sh --jsonfile-pretty report.json https://your-origin.example.com
  ```

- **Qualys SSL Labs** — [ssllabs.com/ssltest](https://www.ssllabs.com/ssltest/). Free, public-internet only (publishes results unless `clear cache` + `do not show on the boards`), grades A+ down to F.

- **Mozilla Observatory** — [observatory.mozilla.org](https://observatory.mozilla.org/) — pairs TLS analysis with the header analysis already in `headers.md`.

- **`openssl s_client`** for quick spot checks:

  ```sh
  openssl s_client -connect your-origin.example.com:443 -servername your-origin.example.com \
    -tls1_3 -brief
  ```

Quick presence/expiry check during a probe:

```sh
echo | openssl s_client -connect your-origin.example.com:443 -servername your-origin.example.com 2>/dev/null \
  | openssl x509 -noout -dates -subject -issuer
```

Looking for: `notAfter=` ≥ 30 days out, `Subject:` matches the hostname, `Issuer:` is a real CA (not your own name).

## How to fix

Three things make a production TLS stack right:

1. **Use a managed cert** (Let's Encrypt via cert-manager, AWS ACM, Cloudflare Origin Certs, Cloud Run / App Runner / Vercel / Netlify auto-certs). Manual cert renewals fail.
2. **Pin protocols and cipher suites at the edge** (reverse proxy, ALB, or CDN). Don't try to do it in app code — your reverse proxy already has battle-tested settings.
3. **Pair TLS with HSTS** (`Strict-Transport-Security`) so the second visit is forced to HTTPS even if the user typed `http://`. See `headers.md`.

### Reference: Mozilla SSL Config Generator

[ssl-config.mozilla.org](https://ssl-config.mozilla.org/) emits ready-to-paste configs for Nginx, Apache, HAProxy, AWS ALB, and others, in three security levels (modern / intermediate / old). Default to **intermediate** unless you can drop legacy clients (then **modern**). Re-generate every ~6 months — recommendations move.

### Nginx

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers   'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384';
ssl_prefer_server_ciphers off;
ssl_session_cache shared:SSL:10m;
ssl_session_timeout 1d;
ssl_stapling on;
ssl_stapling_verify on;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
```

### Express (outgoing HTTPS calls)

Default Node behavior is correct — don't disable it.

```js
import https from 'node:https'
const agent = new https.Agent({
  minVersion: 'TLSv1.2',
  rejectUnauthorized: true,  // explicit
})
```

**Banned**:

```js
const agent = new https.Agent({ rejectUnauthorized: false })   // matches no-reject-unauthorized-false
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'                 // matches no-node-tls-reject-unauthorized-env
```

If you really need a self-signed cert for testing, install it into the OS trust store or pass `ca: fs.readFileSync('mycert.pem')`. Never blanket-disable verification.

### Next.js

Vercel and Netlify auto-provision certs. For a self-managed Next.js (Docker / k8s), terminate TLS at the reverse proxy or ingress; don't try to do it in Node. For outgoing fetch:

```ts
// Node fetch (Next.js server-side) uses the OS trust store. Never set:
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
```

### Django

```py
# settings.py
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')  # if behind a proxy
# Use a reverse proxy or ALB; Django's runserver is not a TLS terminator.
```

Outgoing requests:

```py
import requests
# Default verify=True. Do not pass verify=False.
requests.get('https://api.example.com', timeout=10)
```

### Flask

```py
# Production: serve through Gunicorn or uWSGI behind a TLS-terminating proxy.
# Outgoing:
import requests
requests.get('https://api.example.com', verify=True, timeout=10)
# Banned: requests.get(url, verify=False)   # matches no-python-verify-false
```

### FastAPI

Same posture as Flask — terminate TLS at the reverse proxy (Nginx, Caddy, Traefik) or a CDN. Outgoing HTTPS via `httpx`:

```py
import httpx
client = httpx.AsyncClient(verify=True, timeout=10)
# Banned: httpx.AsyncClient(verify=False)
```

### Rails

```ruby
# config/environments/production.rb
config.force_ssl = true
# Forces HTTPS at the controller layer and emits HSTS via Rack::SSL.
```

Outgoing:

```ruby
require 'net/http'
uri = URI('https://api.example.com')
http = Net::HTTP.new(uri.host, uri.port)
http.use_ssl = true
http.verify_mode = OpenSSL::SSL::VERIFY_PEER   # default; never set VERIFY_NONE
http.min_version = :TLS1_2
```

### Spring

```java
@Bean
RestTemplate restTemplate() throws Exception {
  // Default JDK HttpClient verifies certs. Do NOT install a TrustManager that no-ops checkServerTrusted.
  SSLContext sslContext = SSLContexts.custom()
      .setProtocol("TLSv1.3")
      .build();
  return new RestTemplateBuilder()
      .build();
}
```

### Static sites / edge

- **Cloudflare Pages / Vercel / Netlify** — TLS is managed; you cannot misconfigure it inside the platform. The only knob is "minimum TLS version" (set to **TLS 1.2** at minimum; **TLS 1.3** if you can drop legacy clients).
- **Origin-cert mode (Cloudflare)** — if you front your origin with Cloudflare, the origin still needs a valid cert. Use a Cloudflare Origin Certificate or a real ACME cert. Never put Cloudflare in "Flexible SSL" mode — that's plaintext from origin to Cloudflare.

### What to NOT do

- Don't ship `if (process.env.NODE_ENV === 'development') process.env.NODE_TLS_REJECT_UNAUTHORIZED='0'`. The env will leak somewhere.
- Don't roll your own TLS handshake or custom trust manager.
- Don't pin a single intermediate cert in the client — CAs rotate intermediates. If you need pinning, pin to the **SubjectPublicKeyInfo** of the leaf or a parent that you control rotation for.
- Don't use TLS 1.0 / 1.1 for any new system. Browsers have dropped them; PCI-DSS forbids them.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- **`rejectUnauthorized: false` / `verify=False` / `InsecureSkipVerify: true` in production code paths** → **P0** (matches `no-reject-unauthorized-false`, `no-python-verify-false`). Trivially MITM-able.
- **`NODE_TLS_REJECT_UNAUTHORIZED=0` set anywhere that can reach production** → **P0** (matches `no-node-tls-reject-unauthorized-env`). Process-wide blast radius.
- **Expired certificate** → **P0** while expired (the site is effectively offline / users are training themselves to click through warnings).
- **TLS 1.0 / 1.1 enabled on a current site** → **P1** (regulatory failure for PCI/HIPAA; downgrade-attack surface).
- **Mixed content on a logged-in surface** → **P1** (`<script src="http://`); on a marketing page → **P3**.
- **Weak cipher suites (RC4, 3DES, NULL, EXPORT)** → **P1**.
- **Self-signed cert in production** → **P1** (training users to ignore warnings is a worse outcome than the cert itself).
- **Missing OCSP stapling** → **P3** (hardening gap).
- **TLS 1.2 only when 1.3 is available** → **P3** (modernization gap, no live attack).

## References

- OWASP: [Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- CWE: [CWE-295 Improper Certificate Validation](https://cwe.mitre.org/data/definitions/295.html), [CWE-319 Cleartext Transmission](https://cwe.mitre.org/data/definitions/319.html), [CWE-326 Inadequate Encryption Strength](https://cwe.mitre.org/data/definitions/326.html)
- NIST: [SP 800-52 Rev. 2 — Guidelines for TLS Implementations](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final), [SP 800-57 — Key Management](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final)
- Mozilla: [Server-Side TLS Recommendations](https://wiki.mozilla.org/Security/Server_Side_TLS), [SSL Configuration Generator](https://ssl-config.mozilla.org/)
- Tools: [testssl.sh](https://testssl.sh/), [SSL Labs Server Test](https://www.ssllabs.com/ssltest/), [Mozilla Observatory](https://observatory.mozilla.org/), [hardenize.com](https://www.hardenize.com/)
