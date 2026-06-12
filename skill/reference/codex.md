# Codex — the LLM-slop pattern catalog

## What it is

This is the unique value of this skill. LLMs — Claude included — confidently generate security-broken code that **looks right**: variable names match, the call compiles, the test passes. The dangerous patterns are the small subset that look fine and are not: hand-rolled crypto, custom JWT verifiers, `Math.random()` for tokens, regex "email validators" presented as XSS protection, ad-hoc rate limiters, hardcoded secrets in tests, `Access-Control-Allow-Origin: *` paired with credentials.

The right behavior when asked to write code matching any of these patterns: **refuse on sight and rewrite** to the canonical fix. Don't ship the bad pattern with a comment. Don't add a "TODO: harden this." Refactor.

This doc catalogs ≥20 patterns. Each entry has the **smell** (what you'll see), **why it's wrong**, and the **rewrite** (what to ship instead). Cross-references to the topic doc and ban-list entry where applicable.

## How it fails

Every pattern below has been observed in real LLM output (mine and others'). The failure mode is consistent: the LLM produces code that satisfies the literal ask ("write a token generator", "validate this URL", "encrypt this value") while violating an invariant the ask didn't name ("must be unpredictable", "must reject attacker hosts", "must use an authenticated mode").

## How to detect

- **Static**: `node skill/scripts/ban-check.mjs <dir>` catches most of these — the catalog below is the conceptual catalog; the ban list is the regex.
- **Live**: N/A. This is a code-generation hygiene doc.

## The catalog

### 1. Hand-rolled crypto

**Smell** — any function named `encrypt`, `hmac`, `sign`, `derive_key` that uses `crypto.createHash`, XOR loops, or string operations as primitives.

**Why wrong** — IV reuse, missing MAC, length-extension, timing leaks. Every hand-rolled wrapper has at least one. See `reference/crypto.md`.

**Rewrite** — `crypto.createCipheriv('aes-256-gcm', key, iv)` with `crypto.randomBytes(12)` for IV, or a higher-level library (`@noble/ciphers`, `cryptography` Fernet, `nacl`).

### 2. Custom JWT verify

**Smell** — `token.split('.').map(b => Buffer.from(b, 'base64').toString())` followed by a manual signature check.

**Why wrong** — alg confusion (`alg: none`, HS256 against an RSA pubkey), missing claim validation (`exp`, `nbf`, `iss`, `aud`), and an `==` compare on the signature. See `reference/jwt.md`, ban-list `no-jwt-none-alg`, `no-jwt-verify-without-algorithms`.

**Rewrite** — `jwt.verify(token, key, { algorithms: ['RS256'], audience: 'api.example', issuer: 'https://issuer.example' })` (Node `jose` is even better).

### 3. `Math.random()` for tokens

**Smell** — `const token = Math.random().toString(36).slice(2)`.

**Why wrong** — Mersenne Twister; observable from 624 outputs but realistically predictable from a handful for short tokens. Ban-list `no-math-random-for-secrets`.

**Rewrite** — `crypto.randomBytes(32).toString('base64url')` (Node), `secrets.token_urlsafe(32)` (Python), `SecureRandom` (Java/.NET).

### 4. Regex email validator as XSS protection

**Smell** — "I'll add an email regex so we don't get XSS in this field."

**Why wrong** — Email validation has nothing to do with XSS. Output encoding is the XSS control; an "email" that's actually `"><script>` is rejected by the validator (incidentally), but a clever non-email payload slips through and is then rendered. See `reference/xss.md`.

**Rewrite** — Validate emails because you want emails. Encode output because you want safety. Two separate controls.

### 5. Ad-hoc rate limiter (in-memory Map)

**Smell** — `const counts = new Map(); counts.set(ip, (counts.get(ip) || 0) + 1)`.

**Why wrong** — process-local (multi-instance prod ≠ rate-limited), no expiry (grows forever), per-IP only (residential proxies bypass), race conditions on concurrent requests. See `reference/rate-limit.md`.

**Rewrite** — `express-rate-limit` + Redis store, `upstash/ratelimit`, `slowapi` + Redis. Key by user/email, not just IP.

### 6. Hardcoded secret in test fixtures

**Smell** — `const apiKey = "sk_live_..."` in `__tests__/auth.test.ts`.

**Why wrong** — same secret-disclosure as anywhere else. Git history surfaces it forever; CI logs leak it; "private repo" is not protection. Ban-list `no-hardcoded-stripe-secret`, etc.

**Rewrite** — generate a fake key for the test (`sk_test_${randomBytes(12).toString('hex')}`); inject the real key from env if a live test is genuinely required.

### 7. `Access-Control-Allow-Origin: *` with credentials

**Smell** — `res.header('Access-Control-Allow-Origin', '*'); res.header('Access-Control-Allow-Credentials', 'true');`.

**Why wrong** — Browsers reject this combo (they're stricter than the dev), but the intent — "open CORS plus credentials" — almost always means the dev wanted origin reflection. Reflecting `Origin` with credentials = every site can read the user's authed responses. Ban-list `no-cors-wildcard-with-credentials`. See `reference/cors.md`.

**Rewrite** — explicit allowlist of origins; the response echoes the matched origin only.

### 8. `cors({ origin: true })`

**Smell** — Express `cors({ origin: true, credentials: true })`.

**Why wrong** — `origin: true` reflects whatever `Origin` header arrives; with `credentials: true` this is account takeover from any site. Ban-list `no-cors-origin-true`.

**Rewrite** — `cors({ origin: ['https://app.example.com', 'https://staging.example.com'], credentials: true })`.

### 9. `dangerouslyAllowBrowser: true`

**Smell** — `new Anthropic({ apiKey, dangerouslyAllowBrowser: true })` in a React component.

**Why wrong** — your LLM API key now ships in the JS bundle. Every visitor (and every scraper) has it. Ban-list `no-dangerously-allow-browser`.

**Rewrite** — move the call to a server route (`/api/chat`) that proxies to Anthropic; the bundle never sees the key.

### 10. `disable_csrf` / `csrf().disable()` / `@csrf_exempt` shortcut

**Smell** — "the CSRF middleware was failing my POST request so I disabled it for this route."

**Why wrong** — the middleware was telling you the truth: the request was either missing the token or missing the `SameSite` cookie context. Disabling silences the alarm; the hole is now CSRF. Ban-list `no-csrf-disabled-django`, `no-csrf-disabled-rails`, `no-spring-disable-csrf`.

**Rewrite** — fix the token plumbing. If the route is a bearer-token API and CSRF genuinely doesn't apply, move it under a separate URL prefix that doesn't use cookie auth, and document the carve-out.

### 11. Secrets in `console.log`

**Smell** — `console.log('auth check', { token, password })` "just for debugging."

**Why wrong** — once logged, the secret ships to whatever log sink — Datadog, CloudWatch, the local terminal of whoever's pairing — and is now indexed and searchable. Ban-list `no-secret-in-console-log`. See `reference/logging.md`.

**Rewrite** — log the **event**, not the **secret**: `log.info({ event: 'auth.attempt', userId: req.body.email })`. Use `pino`/`structlog` with redaction.

### 12. `eval(req.body.code)` for "user expressions"

**Smell** — `eval(expr)`, `new Function(code)`, `setTimeout(stringCode, 0)`, `require(req.body.module)`.

**Why wrong** — every one is RCE on tainted input. Ban-list `no-eval`, `no-function-constructor`, `no-settimeout-string`, `no-require-user-input`.

**Rewrite** — parse the expression with a parser (`mathjs.evaluate` for math, `acorn` for JS AST you'll inspect), and refuse anything outside the grammar. If you want "user picks one of N modules", use a static lookup table.

### 13. `path.join(uploadDir, req.body.filename)`

**Smell** — joining a base directory with a user-supplied filename.

**Why wrong** — `..` in the filename escapes the base; writes `/etc/cron.d/pwn`. Ban-list `no-path-join-with-input`. See `reference/upload.md`.

**Rewrite** — `crypto.randomUUID()` for the server-side filename, store the original as metadata. If you must preserve the name, normalize and verify `path.resolve(uploadDir, name).startsWith(path.resolve(uploadDir))`.

### 14. `fetch(req.body.url)`

**Smell** — proxy / preview / webhook handlers that fetch a URL the user supplies.

**Why wrong** — SSRF: cloud metadata, internal admin, `file://`, `gopher://`. Ban-list `no-fetch-user-url`. See `reference/ssrf.md`.

**Rewrite** — allowlist scheme (`https`), allowlist hosts, resolve and reject RFC1918 / loopback / link-local / metadata IPs. Disable redirects on the fetcher.

### 15. `res.redirect(req.query.next)`

**Smell** — `next` parameter blindly passed to a redirect.

**Why wrong** — open redirect (phishing primitive, OAuth flow takeover). Ban-list `no-open-redirect-pattern`.

**Rewrite** — allowlist relative paths; reject `//`, `http`, `https` in the value.

### 16. `db.query(\`SELECT * FROM users WHERE id = ${id}\`)`

**Smell** — template literals in any `query`/`execute`/`raw` call.

**Why wrong** — SQLi. Ban-list `no-sql-template-literal`. See `reference/injection.md`.

**Rewrite** — `db.query('SELECT * FROM users WHERE id = $1', [id])` (pg) / `prisma.user.findUnique({ where: { id } })` / `User.objects.filter(id=id)`.

### 17. `pickle.loads(request.data)`

**Smell** — Python deserialization of any user-influenced bytes.

**Why wrong** — pickle is Turing-complete by design; loading attacker bytes = RCE. Ban-list `no-pickle-loads-user-input`.

**Rewrite** — JSON for cross-trust data; msgpack for binary; pickle only for trusted in-process state.

### 18. `yaml.load(open(f))`

**Smell** — `yaml.load` (no `Loader=SafeLoader`) or `yaml.unsafe_load` on user-supplied YAML.

**Why wrong** — same RCE class as pickle. Ban-list `no-yaml-unsafe-load`.

**Rewrite** — `yaml.safe_load(f)`.

### 19. `if (token == expected)` on a secret comparison

**Smell** — `==` / `===` / `.equals()` against a secret/HMAC/signature.

**Why wrong** — short-circuit comparison leaks how many bytes matched; an attacker can recover the value byte-by-byte over many requests. Ban-list `no-string-equality-on-secret`.

**Rewrite** — `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` (Node), `hmac.compare_digest` (Python), `MessageDigest.isEqual` (Java).

### 20. AES-ECB or `createCipher`

**Smell** — `crypto.createCipher` (deprecated), `'aes-256-ecb'`, `MODE_ECB`.

**Why wrong** — ECB leaks plaintext patterns; `createCipher` uses an MD5-based KDF. Ban-list `no-createcipher-deprecated`, `no-ecb-mode`.

**Rewrite** — `crypto.createCipheriv('aes-256-gcm', key, iv)` with `crypto.randomBytes(12)` for IV; store key in KMS.

### 21. MD5 / SHA-1 for password hashing

**Smell** — `md5(password)`, `crypto.createHash('sha1').update(password).digest('hex')`.

**Why wrong** — fast hashes are GPU-brute-forcible. Ban-list `no-md5-password`.

**Rewrite** — `argon2.hash(password, { type: argon2.argon2id })`, `bcrypt.hash(password, 12)`, `scrypt`.

### 22. JWT `algorithms: ['none']` or no `algorithms:` whitelist

**Smell** — `jwt.verify(token, key)` without `algorithms` option.

**Why wrong** — accepts whatever `alg` the token header claims; `alg: none` skips verification; `alg: HS256` against an RSA pubkey downgrades to symmetric verify with the pubkey as the secret. Ban-list `no-jwt-none-alg`, `no-jwt-verify-without-algorithms`.

**Rewrite** — `jwt.verify(token, key, { algorithms: ['RS256'] })`.

### 23. Prototype-pollution merge

**Smell** — `_.merge({}, req.body)`, `Object.assign({}, req.body)` deep-merging into a fresh object.

**Why wrong** — `req.body.__proto__.isAdmin = true` corrupts every other object. Ban-list `no-prototype-pollution-merge`.

**Rewrite** — `Object.create(null)` as destination, or use a Zod/Yup schema that rejects unknown keys.

### 24. `NEXT_PUBLIC_*_SECRET` / `VITE_*_KEY`

**Smell** — env var with a public prefix and a sensitive-looking name.

**Why wrong** — these prefixes are inlined into the client bundle by the build tool. Ban-list `no-next-public-secret`, `no-vite-env-secret`.

**Rewrite** — drop the prefix; read server-side only.

### 25. `rejectUnauthorized: false` / `verify=False` / `NODE_TLS_REJECT_UNAUTHORIZED=0`

**Smell** — "TLS errors in dev, I'll just disable verification."

**Why wrong** — production code is then trivially MITM-able; a leak of the disable into a prod env file is catastrophic. Ban-list `no-reject-unauthorized-false`, `no-node-tls-reject-unauthorized-env`, `no-python-verify-false`.

**Rewrite** — fix the cert (point at the right CA bundle, install the dev cert in the trust store, use `mkcert` for local).

### 26. Hardcoded private key (`-----BEGIN PRIVATE KEY-----`)

**Smell** — PEM block in source / config / `.env.example`.

**Why wrong** — committing a key compromises it forever; rotation across every downstream system. Ban-list `no-hardcoded-private-key`.

**Rewrite** — generate per environment; store in KMS or Secrets Manager; inject at runtime.

### 27. `app.run(debug=True)` / `DEBUG = True` in prod paths

**Smell** — Flask debug, Django DEBUG, or any framework debug mode hardcoded on.

**Why wrong** — Werkzeug's debugger is an RCE console; Django DEBUG leaks settings + SQL on every error. Ban-list `no-flask-debug-true`, `no-django-debug-true-prod`.

**Rewrite** — env-gated; default off; never `True` in committed code.

### 28. Catching `Exception` and returning `str(e)` to the user

**Smell** — `try: ... except Exception as e: return jsonify({"error": str(e)})`.

**Why wrong** — leaks stack traces, file paths, SQL fragments. The fix is to log internally and return a generic message.

**Rewrite** — `return JSONResponse({"error": "internal error", "id": req_id}, status_code=500)` + structured log with the full trace.

### 29. `innerHTML = ...` / `dangerouslySetInnerHTML` / `v-html` on user content

**Smell** — any string-to-HTML assignment with a value that touched the network.

**Why wrong** — direct XSS sink. Ban-list `no-innerhtml-assignment`, `no-dangerously-set-inner-html`, `no-vue-v-html`.

**Rewrite** — `textContent`, React children, or sanitize with DOMPurify before assigning.

### 30. Permissive CORS "for our internal tool"

**Smell** — `Access-Control-Allow-Origin: *` "because we trust the network."

**Why wrong** — networks are not authentication. If the endpoint returns user data, it's an exfil vector from any browser. Ban-list `no-permissive-cors-anywhere`.

**Rewrite** — auth + explicit origin allowlist, even on "internal" tools. Add SSO if needed.

### 31. Supabase RLS off / `USING (true)`

**Smell** — `create table public.<X>` migration with no `alter table ... enable row level security`, or a policy `using (true)`. Frontend code reads with the anon key.

**Why wrong** — anon key now reads / writes / deletes every row. CVE-2025-48757; ~10% of audited Lovable apps shipped a wide-open table. Ban-list `no-supabase-rls-using-true`. See `reference/vibe.md` entry #1 and `reference/auth.md`.

**Rewrite** — `alter table ... enable row level security; create policy "..." on ... using (auth.uid() = id);`. Service-level reads go server-side with the service-role key, gated on explicit per-request authorization.

### 32. Supabase `service_role` key shipped to the client

**Smell** — `createClient(URL, SUPABASE_SERVICE_ROLE_KEY)` in any path the bundler ships, or `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` / `VITE_SUPABASE_SERVICE_KEY`.

**Why wrong** — service-role bypasses RLS. The key in scope must be the anon key in client code. Ban-list `no-supabase-service-role-in-client`. See `reference/vibe.md` entry #3, `reference/secrets.md`.

**Rewrite** — anon key on the client; service-role only on server routes, behind an authorization gate.

### 33. Frontend-only auth — "hiding the button is access control"

**Smell** — admin button rendered behind `user.role === 'admin'`; `/api/admin/*` has no server-side role check.

**Why wrong** — UI hide is UX, not security. Every server route returning or mutating data must check identity + authorization independently. See `reference/vibe.md` entry #4, `reference/auth.md`.

**Rewrite** — global `requireAuth` middleware that fails closed; per-route `requireRole(...)` for privileged endpoints. Document any public route explicitly.

### 34. IDOR — sequential IDs, no ownership clause

**Smell** — `SELECT * FROM invoices WHERE id = $1` (or ORM equivalent) without `AND user_id = $2`. Sequential integer IDs in URLs.

**Why wrong** — anyone increments the ID and reads someone else's row. Lovable's own API leaked every project for 48 days via this exact pattern. See `reference/vibe.md` entry #6, `reference/api.md` (BOLA).

**Rewrite** — every resource lookup includes the caller's identity in the WHERE clause: `prisma.invoice.findFirst({ where: { id, userId: session.user.id } })`.

### 35. Firebase rules `allow read, write: if true`

**Smell** — `firestore.rules` or `storage.rules` containing `allow read, write: if true;`. The Firebase Console's "test mode" default.

**Why wrong** — every visitor reads and writes every document. The Tea app breach (72K images, 13K govt IDs) was this rule. Ban-list `no-firebase-rule-allow-all`. See `reference/vibe.md` entry #7.

**Rewrite** — explicit rule per collection, gated on `request.auth.uid`. Default deny.

### 36. Plaintext-password compare or store

**Smell** — `if (user.password === req.body.password)`, `INSERT INTO users (..., password) VALUES (..., $rawInput)`, or a client-side equality check on a literal password string.

**Why wrong** — every database leak is a credential-stuffing kit. Use a real password hash. Ban-list `no-plaintext-password-compare`. See `reference/vibe.md` entry #12, `reference/auth.md` (passwords).

**Rewrite** — argon2id (preferred), bcrypt cost ≥12, or scrypt for the hash; constant-time verify; never log, transmit, or store the raw password.

### 37. JWT stored in `localStorage`

**Smell** — `localStorage.setItem('token', jwt)` (or `'auth_token'`, `'access_token'`, `'jwt'`, …).

**Why wrong** — any XSS on the page reads `localStorage` and exfiltrates the token. Long-lived JWTs (30-day expiry) make this a permanent compromise. Ban-list `no-jwt-in-localstorage`. See `reference/vibe.md` entry #13, `reference/jwt.md`.

**Rewrite** — httpOnly Secure SameSite=Strict cookie for the refresh token; short access token (≤15 min) kept in memory only. Refresh on demand.

### 38. Missing webhook signature verification

**Smell** — `app.post('/webhooks/stripe', (req, res) => { /* trust req.body */ })` with no `stripe.webhooks.constructEvent(...)`.

**Why wrong** — anyone posts a forged event and flips subscription state, role, or any side effect the handler triggers. See `reference/vibe.md` entry #14, `reference/api.md`.

**Rewrite** — verify the signature on the *raw* body before parsing JSON. Reject mismatches with no diagnostic detail.

### 39. Slopsquatting — hallucinated package imports

**Smell** — an `import` for a package that "sounds right" but isn't on the registry. Common shapes: stripped-vowel typos, dashes-vs-underscores swaps, missing `@scope/`, version embedded in the name.

**Why wrong** — USENIX 2025 measured 19.7% of AI-suggested package names as hallucinated. Attackers register the hallucinated name and ship malware. The `huggingface-cli` proof-of-concept already saw 30K+ downloads. See `reference/vibe.md` entry #17, `reference/deps.md`.

**Rewrite** — before installing any AI-suggested package, verify it exists on the real registry; check download count, first-publish date, and maintainer reputation. Pin versions; require lockfile signatures (`npm audit signatures`, `pip install --require-hashes`).

### 40. Inverted auth guard — `if (!user) grantAccess()`

**Smell** — guards that fail open on missing identity. `if (!user) return next();`, `if (!session) { req.user = adminUser; }`, `if (!apiKey) allow = true;`.

**Why wrong** — the demo flow never hits the negative case; the negative case is "no auth header at all" which is exactly the attacker's case. Documented in Lovable apps exposing 18K user accounts. See `reference/vibe.md` entry #20, `reference/auth.md`.

**Rewrite** — every auth guard is positive. `if (!user) return res.status(401)`. Public routes are an explicit allowlist (`if (PUBLIC_ROUTES.includes(req.path)) return next();`), never an absence-of-check.

## How to fix

When you spot any of these in code you're about to ship:

1. **Stop**. Don't add a TODO. Don't add a workaround. Refactor now.
2. **Apply the rewrite** above.
3. **Run `node skill/scripts/ban-check.mjs`** to confirm no peers slipped in.
4. **If a colleague asked you to "just disable" a control**, link them to this doc — the catalog is here so the discussion is concrete, not abstract.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

Each catalog entry has a corresponding ban-list severity. As a rule:
- Items 1–2, 12, 14–18, 20, 22, 24–26 — **P0/P1** (RCE, key/data exposure, auth bypass).
- Items 3–11, 19, 21, 23 — **P1/P2** (predictable secrets, hardening bypasses).
- Items 27–30 — context-dependent; production exposure flips them to **P0/P1**.
- Items 31–38 (vibe-coded reflexes) — **P0** by default (RLS off, frontend-only auth, IDOR, Firebase open rules, plaintext pw, service-role in client, missing webhook sig, JWT in localStorage). See `reference/vibe.md` for the curated ranking.
- Items 39–40 — **P1/P2** (supply chain via hallucinated import; inverted-guard auth bypass).

Catalog patterns observed in code **shipped to prod** are real findings, not theoretical. Track them; rewrite them.

## References

- The ban-list (`SECURITY.bans.json`) is the regex equivalent of this catalog; this doc is the conceptual map.
- OWASP: [Top 10 (2021)](https://owasp.org/Top10/) — most of these are A03 Injection, A02 Cryptographic Failures, or A07 Auth Failures.
- "Lost in Translation: Exposing Hidden LLM Vulnerabilities in Code Translation" and similar academic work on LLM-generated insecure code patterns.
- The other `reference/*.md` docs — every catalog entry links back to the topic ref where the canonical fix lives.
