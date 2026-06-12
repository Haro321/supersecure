# Worked example — Express hardening (`acme-api`)

**Stack:** Express 4 + Postgres + JWT bearer auth + a small `/admin` surface. Cookie auth is not in use. Deployed to one VPS behind Cloudflare.

**Scope of the pass:** the entry routes (`/login`, `/reset`, `/api/orders/:id`), the JWT verify path, the CORS / headers config, and the dep manifest.

This is the smallest set of issues you find on a real "we never audited it" Express app — six findings, three of them load-bearing. The point of the example is shape: how `supersecure` surfaces them, how they're tiered, and what the canonical fix looks like per topic. The fixes are the snippets the per-topic refs (`reference/jwt.md`, `reference/crypto.md`, `reference/cors.md`, `reference/csp.md`, `reference/rate-limit.md`, `reference/logging.md`) would produce; the example just stitches them together.

---

## Before — what was there

`src/auth.js`

```js
import jwt from 'jsonwebtoken'
import crypto from 'crypto'

const SECRET = process.env.JWT_SECRET // OK so far

// Issue 1 (P0): no algorithm pinning → alg:none / RS-vs-HS confusion
export function requireAuth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1]
  try {
    req.user = jwt.verify(token, SECRET)
    console.log('User logged in', req.user.email, token)  // Issue 2 (P2): token leak
    next()
  } catch {
    res.status(401).end()
  }
}

// Issue 3 (P0/P1): Math.random is NOT a CSPRNG
export function passwordResetToken() {
  return Math.random().toString(36).slice(2) + Date.now()
}
```

`src/server.js`

```js
import express from 'express'
import cors from 'cors'
import helmet from 'helmet'

const app = express()
app.use(express.json())

// Issue 4 (P0): origin:true reflects Origin + credentials = give-every-site-the-session
app.use(cors({ origin: true, credentials: true }))

// Issue 5 (P2): helmet defaults only; no CSP, no HSTS preload
app.use(helmet())

// Issue 6 (P1): /login has no rate limit
app.post('/login', async (req, res) => { /* ... */ })

app.post('/admin/grant-role', requireAuth, async (req, res) => { /* ... */ })

app.listen(3000)
```

`package.json` (excerpt):

```json
{ "dependencies": { "jsonwebtoken": "^8.5.1", "axios": "^0.27.2", "helmet": "^4.6.0" } }
```

---

## Invocation

```text
/supersecure audit ./acme-api
```

The audit sub-agent runs `context.mjs`, `ban-check.mjs`, `secret-scan.mjs`, `taint-grep.mjs`, `dep-audit.mjs`; reads the auth file and the server file; scores the five dimensions; tiers each finding.

Excerpt of the posture summary it returns:

| # | Dimension | Score | Key finding |
|---|---|---|---|
| 1 | Surface | 2 | One auth flow; no admin separation at the route layer; secrets via env |
| 2 | Defense | 1 | `cors({ origin: true, credentials: true })` (`no-cors-origin-true`); helmet defaults; no `/login` rate limit |
| 3 | Crypto | 1 | `jwt.verify` with no `algorithms`; `Math.random()` for reset tokens |
| 4 | Operations | 1 | Token printed in `console.log`; no audit log on `grant-role` |
| 5 | Supply chain | 2 | `axios@0.27` flagged by `npm audit`; `jsonwebtoken@8` outdated |
| **Total** | | **7/20** | **Weak** |

Then it tags each finding and routes each to the matching `harden` workflow.

---

## After — the fixes

`src/auth.js`

```js
import jwt from 'jsonwebtoken'
import crypto from 'crypto'

const SECRET = process.env.JWT_SECRET
if (!SECRET) throw new Error('JWT_SECRET is required')

// Fix for Issue 1 — algorithm pinning
export function requireAuth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1]
  if (!token) return res.status(401).end()
  try {
    req.user = jwt.verify(token, SECRET, {
      algorithms: ['HS256'],          // pin
      maxAge: '15m',
      issuer: 'acme-api',
      audience: 'acme-web',
    })
    // Fix for Issue 2 — log identity, NEVER the token
    req.log.info({ userId: req.user.sub }, 'auth ok')
    next()
  } catch (err) {
    req.log.info({ err: err.message }, 'auth failed')
    res.status(401).end()
  }
}

// Fix for Issue 3 — CSPRNG, not Math.random
export function passwordResetToken() {
  return crypto.randomBytes(32).toString('base64url')
}
```

`src/server.js`

```js
import express from 'express'
import cors from 'cors'
import helmet from 'helmet'
import rateLimit from 'express-rate-limit'

const app = express()
app.use(express.json({ limit: '64kb' }))

// Fix for Issue 4 — explicit allowlist; credentials only with allowlist
const ALLOWED = new Set([
  'https://app.acme.com',
  'https://admin.acme.com',
])
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || ALLOWED.has(origin)),
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  maxAge: 600,
}))

// Fix for Issue 5 — helmet with explicit CSP + long HSTS + frame deny
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'"],
      styleSrc:   ["'self'"],
      imgSrc:     ["'self'", 'data:'],
      connectSrc: ["'self'", 'https://api.acme.com'],
      frameAncestors: ["'none'"],
      objectSrc:  ["'none'"],
      baseUri:    ["'self'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: [],
    },
  },
  strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true, preload: true },
}))

// Fix for Issue 6 — rate limit /login (and /reset, and /signup)
const loginLimiter = rateLimit({
  windowMs: 60_000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  // Fail closed: if Redis-backed store fails, deny rather than open.
})
app.post('/login', loginLimiter, async (req, res) => { /* ... */ })

app.post('/admin/grant-role', requireAuth, requireAdmin, audit('role.grant'), async (req, res) => { /* ... */ })

app.listen(3000)
```

`package.json` (excerpt):

```json
{
  "dependencies": {
    "jsonwebtoken": "^9.0.2",
    "axios": "^1.7.4",
    "helmet": "^7.1.0",
    "express-rate-limit": "^7.4.0"
  }
}
```

After re-running `/supersecure audit`, the posture moves to **15/20 — Strong**. The remaining gaps (audit-log retention, SBOM, dependency pinning policy) are P3 hardening work tracked in the team's tech-debt backlog.

---

## Severity table

| # | Finding | Tier | Lever | Reference |
|---|---|---|---|---|
| 1 | `jwt.verify(token, SECRET)` — no `algorithms` pinned | **P0** | `algorithms: ['HS256']`, plus issuer/audience/maxAge | [reference/jwt.md](../skill/reference/jwt.md) |
| 2 | `console.log('User logged in', email, token)` — token leak | **P2** | Structured logger; never log credentials | [reference/logging.md](../skill/reference/logging.md) |
| 3 | `Math.random()` for password reset token — predictable | **P0** | `crypto.randomBytes(32).toString('base64url')` | [reference/crypto.md](../skill/reference/crypto.md) |
| 4 | `cors({ origin: true, credentials: true })` — give-every-site-the-session | **P0** | Allowlist callback; `credentials: true` only with allowlist | [reference/cors.md](../skill/reference/cors.md) |
| 5 | `helmet()` defaults — no CSP, weak HSTS | **P2** | Explicit CSP + 1-year HSTS with preload | [reference/csp.md](../skill/reference/csp.md), [reference/headers.md](../skill/reference/headers.md) |
| 6 | No rate limit on `/login` — credential stuffing wide open | **P1** | `express-rate-limit` 5/min/IP, fail closed | [reference/rate-limit.md](../skill/reference/rate-limit.md), [reference/auth.md](../skill/reference/auth.md) |

Tiers cite the [severity ladder in `SECURITY.md`](../SECURITY.md#severity-ladder) verbatim. Pre-auth promoted #1, #3, #4 to P0; #2 stays P2 because the token leaks to *server* logs, not the user (`reference/logging.md`'s tiering rule).

## Follow-ups

```text
/supersecure deps                          # confirm dep upgrades clear the npm-audit report
/supersecure probe https://api.acme.com    # verify the headers actually land at the edge
/supersecure threat-model                  # if .supersecure/threatmodel.md doesn't exist yet
```
