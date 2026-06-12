# Vibe — what AI scaffolders ship broken

## What it is

Sites built with AI scaffolders — Lovable, v0, Bolt.new, Cursor, Replit Agent, Windsurf, Claude Code, ChatGPT/Copilot — share a recurring set of security defects. The defects are not random LLM hallucinations. They are the **happy path of "make the preview work"** colliding with security invariants the prompt didn't name. Every AI scaffolder has the same blind spots; every audit of a vibe-coded site finds the same 10-15 patterns.

This doc is the canonical catalog. Each entry names the pattern, gives the failure shape, cites where it's been documented in 2025–2026, and points at the fix. `/supersecure vibe [target]` runs the audit through this lens.

Vibe is not separate from the rest of the skill — every pattern below cross-references a deeper topic doc (`auth.md`, `secrets.md`, `cors.md`, `injection.md`, …). The contribution of `vibe.md` is **selection and ordering**: of the 100+ web-sec patterns, these are the 20 that *actually ship*.

## How it fails

The meta-pattern is consistent. AI scaffolders optimize for "the preview compiles and the demo flow works," not "fails closed under attack." That produces a recognizable shape:

- **Auth lives in the UI.** Admin button rendered behind `user.role === 'admin'`. The button is hidden, but `/api/admin/*` has no auth check. Frontend-only access control.
- **The default config is "open."** Supabase tables ship without RLS, Firebase rules ship with `allow read, write: if true`, CORS is wildcarded, rate limits are nil. The scaffolder produces them because the demo needs to work in one click.
- **Secrets ride along.** `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`, AWS keys in client bundles, `OPENAI_API_KEY` in `.env` committed with the rest. The framework inlines anything prefixed with the build tool's public marker, and the scaffolder names things eagerly.
- **The platform's preview URL is "production."** `*.lovable.app`, `*.vercel.app`, `*.netlify.app` — the scaffolder treats these as ephemeral test URLs; the user treats them as live products. Admin dashboards, internal tools, paid features ship to those subdomains with no auth wall.
- **Verifications shipped off.** "Test mode" Firebase rules, `verify=False` in `requests`, `rejectUnauthorized: false`, `DEBUG = True`. The scaffolder added them to clear a local error and never turned them back on.

The result is reliably exfiltratable user data, takeable-over admin panes, and runaway API bills.

## How to detect

Run, in order:

1. `node skill/scripts/context.mjs <path>` — establishes stack + threat model presence.
2. `node skill/scripts/ban-check.mjs <path>` — flags the regex-detectable patterns below (see ban-list IDs in each entry).
3. `node skill/scripts/secret-scan.mjs <path>` — flags `NEXT_PUBLIC_*`, `VITE_*`, committed `.env`, service-role keys.
4. For deployed targets: `node skill/scripts/headers-check.mjs <url>`, `node skill/scripts/cors-eval.mjs <url>`, `node skill/scripts/cookie-check.mjs <url>` — **only after** `probe-auth.mjs` clears the URL.
5. Walk the catalog below against the codebase. The patterns are visible to a 5-minute grep tour; the catalog is the grep prompt.

## How to fix

For each catalog entry: the **Rewrite** line is the canonical fix. The **Deep dive** line names the topic doc that owns the full pattern (severity criteria, stack snippets, more attack variants). The vibe catalog is the index; the topic doc is the encyclopedia.

When a finding is in the top 5 of this catalog and is shipped to production, treat it as a P0 by default — these are not theoretical.

## The catalog (top 20, ranked by frequency in 2025–2026 incidents)

### 1. Supabase RLS missing or `USING (true)`

**Smell** — `create table ...` without `enable row level security`, or a policy that reads `USING (true)`. Frontend code does `supabase.from('users').select('*')` with the anon key.

**Why it ships** — Supabase's UI lets you create tables without RLS; AI scaffolders rarely emit the `alter table ... enable row level security` line. The demo works because the anon key has access; production "works" the same way, except now every visitor reads every row.

**Real impact** — CVE-2025-48757; ~10–11% of audited Lovable apps (170 of 1645) had at least one wide-open table at production. Documented headline cases include exposed user PII, paid-content tables, and admin-only dashboards.

**Rewrite** —
```sql
alter table public.users enable row level security;
create policy "users read own row"
  on public.users for select
  using (auth.uid() = id);
create policy "users update own row"
  on public.users for update
  using (auth.uid() = id);
```
For service-level reads, do them server-side with the service-role key and explicit per-request authorization checks. Never `using (true)`.

**Ban-list** — `no-supabase-rls-using-true`.

**Deep dive** — `reference/auth.md` (authorization section), `reference/api.md` (BOLA section).

**Sources** — [mattpalmer.io](https://mattpalmer.io/posts/statement-on-CVE-2025-48757/), [Wiz](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps).

---

### 2. Hardcoded API keys and `NEXT_PUBLIC_*` / `VITE_*` secrets in the client bundle

**Smell** — env vars with the build tool's public prefix and a sensitive-looking name (`NEXT_PUBLIC_STRIPE_SECRET_KEY`, `VITE_OPENAI_API_KEY`); literal `sk-…`, `sk_live_…`, AWS access keys inside `app/`, `src/`, or any JSX.

**Why it ships** — the prefix's only purpose is to make the variable available to client code. The scaffolder, asked to "use the OpenAI key", picks the env var name that lets the import compile. The build tool then inlines it into the static JS bundle.

**Real impact** — Bolt founder ate hundreds of dollars in OpenAI overnight; a Firebase incident hit $60K in 13 hours; RedHunt's scan: ~1-in-5 vibe-coded sites had at least one leaked secret. GitGuardian's 2026 report: 28.65M new secrets on public GitHub in 2025; commits from Claude-Code-assisted workflows leaked at ~2× the human baseline.

**Rewrite** — move the API call to a server route (Next.js Route Handler, Vercel/Netlify function, Express route) that reads the key from a server-only env var. The client calls that proxy. Never prefix a secret with `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `EXPO_PUBLIC_`, or `REACT_APP_`.

**Ban-list** — `no-next-public-secret`, `no-vite-env-secret`.

**Deep dive** — `reference/secrets.md`.

**Sources** — [Wiz](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps), [Cremit](https://cremit.io/blog/vercel-secret-exposure-case-study), [RedHunt Labs](https://redhuntlabs.com/blog/echoes-of-ai-exposure-thousands-of-secrets-leaking-through-vibe-coded-sites-wave-15-project-resonance/), [GitGuardian 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/).

---

### 3. Supabase `service_role` key shipped to the browser

**Smell** — `createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)` in any code under `app/`, `src/`, `components/`, or any path the bundler will reach. Or env var named `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` / `VITE_SUPABASE_SERVICE_KEY`.

**Why it ships** — the service-role key bypasses RLS, so "use the service-role key" makes RLS errors go away. The scaffolder, asked to fix a permission error, swaps in the higher-privilege key. The key then ships in the bundle along with everything else under the public prefix.

**Real impact** — Moltbook leak: 1.5M API tokens + 30K emails. Distinct from #1 — RLS doesn't save you when the bypass key is on every page.

**Rewrite** — the service-role key never leaves the server. Use the anon key on the client; create a server route for any operation that needs to bypass RLS, and gate the route on an authorization check. Audit every `createClient` call site — if it's in a file the bundler ships, the key in scope must be the anon key.

**Ban-list** — `no-supabase-service-role-in-client`.

**Deep dive** — `reference/secrets.md`, `reference/auth.md`.

**Sources** — [Wiz](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps), [Supabase security guidance](https://supabase.com/docs/guides/api/api-keys).

---

### 4. Frontend-only auth — "hiding the button is access control"

**Smell** — admin button rendered behind `user.role === 'admin'`. `/api/admin/users` has no role check on the server. Or a React filter narrowing `GET /api/users` to "your team" while the server still returns every user.

**Why it ships** — the demo works because the UI hides what the user shouldn't see. The server check is invisible during the preview, so the scaffolder doesn't add it.

**Real impact** — repeatedly the top finding in audits of 100+ AI apps (~21% had no auth on at least one API endpoint).

**Rewrite** — **every** server endpoint that returns or mutates data must check the caller's identity and the caller's authorization for that resource. The UI hide is a UX layer, not a security layer. Pattern:
```ts
// Express
app.get('/api/admin/users', requireAuth, requireRole('admin'), async (req, res) => {
  // ...
});

// Next.js Route Handler
export async function GET(req: NextRequest) {
  const session = await auth();
  if (!session || session.user.role !== 'admin') return new Response('Unauthorized', { status: 401 });
  // ...
}
```

**Ban-list** — no clean regex (intent is structural). Run `/supersecure auth` to walk every route.

**Deep dive** — `reference/auth.md` (authorization), `reference/api.md`.

**Sources** — [ship-safe.co](https://ship-safe.co/blog/v0-vercel-security-risks), [XDA on vibe-coded leaks](https://www.xda-developers.com/keep-finding-vibe-coded-apps-leak-user-data/).

---

### 5. Unauthenticated API routes / Server Actions

**Smell** — Next.js Server Action `createUser(formData)` with no `await auth()` check. v0/Cursor-emitted `/api/admin/*` route handler that reads `req.body` and writes the DB without checking who's calling. Express routes mounted under `/api/internal/*` with no middleware.

**Why it ships** — Server Actions feel like local function calls; the auth context is implicit in the UI; the scaffolder assumes "if the user reached this UI, they're logged in." That assumption never reaches the server.

**Rewrite** — first line of every server handler is identity + authorization. No exceptions. Apply a global middleware (`requireAuth`) that fails closed; opt-out per-route only with a documented reason.

**Ban-list** — no clean regex (same as #4).

**Deep dive** — `reference/auth.md`, `reference/api.md`.

**Sources** — [ship-safe.co](https://ship-safe.co/blog/v0-vercel-security-risks), [Polydefender](https://www.polydefender.com/security/v0).

---

### 6. IDOR / BOLA — sequential IDs, no ownership check

**Smell** — `GET /api/invoices/:id` runs `SELECT * FROM invoices WHERE id = :id` without `AND user_id = :currentUser`. IDs are sequential integers (`/api/projects/421`). Or a hashed ID that's still derivable.

**Why it ships** — the demo data has one user; the route returns the row by ID; "filter by user" is conceptually a separate step the prompt didn't ask for.

**Real impact** — Lovable's own API had this for 48 days. Every free-tier user could read every project's source plus DB credentials. BOLA is the OWASP API-Top-1 vulnerability of 2023 and 2024 for a reason.

**Rewrite** — every resource lookup gets the caller's identity as a WHERE clause:
```sql
SELECT * FROM invoices WHERE id = $1 AND user_id = $2
```
Or in Prisma:
```ts
prisma.invoice.findFirst({ where: { id, userId: session.user.id } })
```
If the resource is multi-tenant (team-scoped), the WHERE clause checks team membership instead of personal ownership. The check is *every* request, *every* resource.

**Ban-list** — no clean regex (structural).

**Deep dive** — `reference/auth.md` (IDOR section), `reference/api.md` (BOLA section).

**Sources** — [Halborn](https://www.halborn.com/blog/post/lovable-data-leak-bola-vulnerability-and-app-security-risks), [Bugcrowd](https://bugcrowd.com/blog/hacking-vibe-coded-apps).

---

### 7. Firebase rules: `allow read, write: if true`

**Smell** — `firestore.rules` (or `database.rules.json`, or `storage.rules`) containing `allow read, write: if true;` — Firebase's "test mode" default. Or the file missing entirely (the Console default is test mode).

**Why it ships** — Firebase Console's test mode is the one-click default. The 30-day timer that's supposed to expire it gets renewed in CI or just ignored.

**Real impact** — the Tea app breach (72K user images, 13K government IDs, 1.1M private messages). Numerous smaller incidents.

**Rewrite** —
```javascript
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
    match /public/{document=**} {
      allow read: if true;
      allow write: if false;
    }
  }
}
```
Same shape for `storage.rules`. Every collection gets an explicit rule. The default is deny.

**Ban-list** — `no-firebase-rule-allow-all`.

**Deep dive** — `reference/auth.md`, `reference/infra.md` (cloud defaults).

**Sources** — [Barracuda on the Tea breach](https://blog.barracuda.com/2025/12/22/vibe-coding-and-the-tea-app-breach), [vibe-eval.com](https://vibe-eval.com/backend-security/firebase-security-rules/).

---

### 8. Wildcard CORS

**Smell** — `app.use(cors())` (Express, defaults to `Access-Control-Allow-Origin: *`); `allow_origins=["*"]` (FastAPI); manual `res.header('Access-Control-Allow-Origin', '*')`. Or `cors({ origin: true, credentials: true })` — even worse.

**Why it ships** — every AI scaffolder emits this as the default CORS line because "I got a CORS error" is the most common bug report and "open it up" is the path of least resistance.

**Rewrite** — explicit origin allowlist; never reflect; credentials → never `*`. See `reference/cors.md`.

**Ban-list** — `no-cors-wildcard-with-credentials`, `no-cors-origin-true`, `no-permissive-cors-anywhere`.

**Deep dive** — `reference/cors.md`.

**Sources** — [dev.to on Cursor defaults](https://dev.to/chandan_karn_fb750e731394/cursors-cors-config-is-wide-open-by-default).

---

### 9. No rate limiting anywhere

**Smell** — `/api/login`, `/api/signup`, `/api/reset-password`, `/api/chat` (LLM proxy) with no rate-limit middleware. Or an in-memory `Map`-based "rate limiter" (see codex #5).

**Why it ships** — the demo has one user; rate limits are conceptually about adversaries, which the demo doesn't have. Scaffolders skip them.

**Real impact** — credential stuffing on auth endpoints; runaway-bill incidents on LLM proxies (the Bolt-OpenAI case).

**Rewrite** — `express-rate-limit` + Redis store for Node; `slowapi` + Redis for FastAPI; `django-ratelimit` + cache backend; `Rack::Attack` for Rails. Key by user-id when authenticated, IP when not (residential-proxy aware: track per-account, not just per-IP).

**Ban-list** — no clean regex (absence is hard to detect via grep; use ops audit).

**Deep dive** — `reference/rate-limit.md`.

**Sources** — [Bugcrowd](https://bugcrowd.com/blog/hacking-vibe-coded-apps), [Autonoma](https://getautonoma.com/blog/vibe-coding-security-risks/).

---

### 10. XSS via `dangerouslySetInnerHTML` (no DOMPurify)

**Smell** — `dangerouslySetInnerHTML={{ __html: post.body }}` where `post.body` is user-supplied. Or `<div v-html="comment.body">`. Or `innerHTML = userInput`.

**Why it ships** — the prompt was "render the user's bio with markdown formatting" and the scaffolder reached for raw HTML insertion.

**Real impact** — Veracode benchmark: 86% XSS failure rate across 100+ LLMs on the equivalent task.

**Rewrite** — render Markdown through a sanitizer-aware library (`react-markdown` with no `rehype-raw`; `marked` + `DOMPurify`); for arbitrary user HTML, sanitize with `DOMPurify.sanitize(html, { USE_PROFILES: { html: true } })` before assigning.

**Ban-list** — `no-dangerously-set-inner-html`, `no-innerhtml-assignment`, `no-vue-v-html`.

**Deep dive** — `reference/xss.md`.

**Sources** — [Veracode 2025 GenAI Code Security report](https://www.veracode.com/blog/genai-code-security-report/), [vibedoctor.io](https://vibedoctor.io/blog/sec-003-xss-vulnerabilities-react-nextjs/).

---

### 11. SQL injection via string concat or template literal

**Smell** — `f"SELECT * FROM users WHERE id={user_input}"`, `` `SELECT * FROM users WHERE id = ${id}` ``, `User.objects.raw("SELECT … " + email)`.

**Why it ships** — the scaffolder reaches for the shortest expression. Template literals look idiomatic.

**Rewrite** — parameterized queries always. ORMs / query builders for anything beyond trivial. See `reference/injection.md`.

**Ban-list** — `no-sql-template-literal`.

**Deep dive** — `reference/injection.md`.

**Sources** — [Stanford on AI-assistant SQLi rates (arXiv:2211.03622)](https://arxiv.org/html/2211.03622v3), [Vidoc](https://blog.vidocsecurity.com/blog/vibe-coding-security-vulnerabilities/).

---

### 12. Plaintext-password compare or store

**Smell** — `if (user.password === req.body.password)` server-side. `INSERT INTO users (email, password) VALUES (...)` with `password` being the raw input. Or — verbatim from a Wiz-scanned Lovable app — a literal client-side `if (input === "welcometoredacted")` shipping in the JS bundle.

**Why it ships** — the prompt said "let users log in"; the demo data has one account; equality comparison is the obvious primitive.

**Rewrite** — `argon2id` (preferred), `bcrypt(cost ≥ 12)`, or `scrypt` to hash at registration; `argon2.verify(hash, input)` / `bcrypt.compare(input, hash)` to verify. Constant-time comparison only. Never store, log, or transmit the raw password.

**Ban-list** — `no-plaintext-password-compare`.

**Deep dive** — `reference/auth.md` (passwords).

**Sources** — [Wiz](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps), [Vidoc](https://blog.vidocsecurity.com/blog/vibe-coding-security-vulnerabilities/).

---

### 13. Weak / hardcoded JWT secret + token stored in `localStorage`

**Smell** — `jwt.sign(payload, "secret")` or `"my-app-jwt-secret"`; tokens then written to `localStorage` (`localStorage.setItem('token', jwt)`); long expiry (30 days), no refresh, no rotation.

**Why it ships** — the prompt was "add login"; "secret" is the placeholder the scaffolder picked; `localStorage` is the obvious place because it survives reload.

**Real impact** — Vidoc found six distinct flaws on a single AI-generated login flow.

**Rewrite** — secret from env, 256+ bits of entropy (`crypto.randomBytes(32).toString('base64')`); rotate per a schedule and key-by-`kid`; short access tokens (≤15 min) + httpOnly Secure SameSite refresh cookies. Never `localStorage` — XSS reads `localStorage` trivially.

**Ban-list** — `no-jwt-in-localstorage`, `no-jwt-none-alg`, `no-jwt-verify-without-algorithms`.

**Deep dive** — `reference/jwt.md`.

**Sources** — [Vidoc](https://blog.vidocsecurity.com/blog/vibe-coding-security-vulnerabilities/).

---

### 14. Missing webhook signature verification

**Smell** — `app.post('/webhooks/stripe', (req, res) => { /* trust req.body */ })`. No `stripe.webhooks.constructEvent(payload, signature, secret)`. Same for Supabase, Clerk, GitHub, Linear, Slack, Polar.

**Why it ships** — the docs show a "quickstart" handler that skips the signature step for brevity. The scaffolder reproduces the quickstart.

**Real impact** — forged POSTs flip subscriptions on; forged GitHub webhook updates deploy state; forged Clerk webhooks flip user roles.

**Rewrite** — every webhook handler verifies the signature *before* parsing the body:
```ts
// Stripe
const sig = req.headers['stripe-signature'];
let event;
try {
  event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);
} catch { return res.status(400).send('bad signature'); }
// Now safe to use event
```
For frameworks that pre-parse JSON, capture `rawBody` first (`express.raw({ type: 'application/json' })` on the webhook route only). Reject on signature mismatch with no detail.

**Ban-list** — no clean regex (absence is hard to detect via grep; flag in audit walkthrough).

**Deep dive** — `reference/api.md`.

**Sources** — [TheNextWeb on Lovable webhooks](https://thenextweb.com/news/lovable-vibe-coding-security-crisis-exposed), Stripe/Supabase official docs.

---

### 15. Public cloud storage buckets

**Smell** — Supabase Storage bucket created with public access, S3 bucket without IAM, Firebase Storage with `allow read: if true`. Uploaded user media (avatars, IDs, signed PDFs) accessible to anyone with the URL.

**Why it ships** — the demo upload-and-view flow needs read access for the preview; the scaffolder picks the option that works without auth gymnastics.

**Real impact** — ID-verification incident exposed ~70K selfies and ~13K passports. EXIF/GPS metadata still on uploaded photos.

**Rewrite** — buckets default to private; serve files through signed URLs (Supabase `getSignedUrl`, S3 `getSignedUrl`, Firebase `getDownloadURL` with token); strip EXIF on upload; segregate trust levels (public/avatar/private) per bucket; quotas and content-type allowlists.

**Ban-list** — `no-firebase-rule-allow-all` (Storage rules variant).

**Deep dive** — `reference/upload.md`, `reference/infra.md`.

**Sources** — [XDA on vibe-coded ID-verification leak](https://www.xda-developers.com/keep-finding-vibe-coded-apps-leak-user-data/).

---

### 16. Verbose errors + debug mode in production

**Smell** — `app.run(debug=True)`, `DEBUG = True` in `settings.py`, `NODE_ENV` not pinned, `app.use(errorHandler({ dumpExceptions: true }))`, JSON error responses containing `stack`, `query`, `params`.

**Real impact** — Werkzeug debug → RCE console; Django DEBUG → settings + raw SQL on every error; stack traces leak file paths and library versions.

**Rewrite** — env-gated; default off; CI assert `DEBUG == False` for the production build; error handler returns `{ error: "internal", id: requestId }` and logs the trace server-side.

**Ban-list** — `no-flask-debug-true`, `no-django-debug-true-prod`.

**Deep dive** — `reference/infra.md`, `reference/logging.md`.

**Sources** — [escape.tech on debug-mode leaks](https://escape.tech/academy/disable-debug-mode/).

---

### 17. Slopsquatting (hallucinated package imports)

**Smell** — `import` of a package whose name "sounds right" but doesn't exist on the registry — until an attacker registers it. Common AI hallucinations: stripped-vowel typos, dashes-vs-underscores swaps, missing `@scope/`, version numbers in the name (`react-19-toast`).

**Real impact** — USENIX 2025 study: 19.7% of 576K AI-suggested package names were hallucinated; 43% reproducible across runs. `huggingface-cli` proof-of-concept (a real malicious package) reached 30K+ downloads.

**Rewrite** — pin every dependency to a version; lockfile in CI; `npm audit signatures` / `pip install --require-hashes`; before installing any new dep, verify it exists on the real registry and check download counts + first-publish date. If the package name was suggested by an AI, double-check the URL.

**Ban-list** — no clean regex; covered by `reference/deps.md` workflow.

**Deep dive** — `reference/deps.md`, `reference/supply-chain.md`.

**Sources** — [Socket on slopsquatting](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks), [Lasso](https://www.lasso.security/blog/ai-package-hallucinations).

---

### 18. `eval()` / template-string injection

**Smell** — `eval(expr)`, `new Function(code)`, `setTimeout(stringCode, 0)`, `render_template_string(userField)` (Flask SSTI), `Mustache.render(tpl, userData)` with `tpl` user-supplied.

**Real impact** — a Claude-generated invoice app contained `eval(invoice[7])` (RCE) and `render_template_string(userField)` (SSTI). arXiv:2310.02059: CWE-94 (code injection) is the second-most-frequent CWE in real Copilot output samples.

**Rewrite** — parsers, not evaluators. `mathjs.evaluate` for math, `acorn` for JS AST you'll inspect, allowlisted template variables only.

**Ban-list** — `no-eval`, `no-function-constructor`, `no-settimeout-string`, `no-require-user-input`.

**Deep dive** — `reference/injection.md` (template + code injection sections), `reference/codex.md` (entry #12).

**Sources** — [Bugcrowd](https://bugcrowd.com/blog/hacking-vibe-coded-apps), [arXiv:2310.02059](https://arxiv.org/abs/2310.02059).

---

### 19. `.env` committed to a public repo

**Smell** — `.env`, `.env.local`, `.env.production` tracked in git. `.gitignore` missing the entry. CI logs that print env contents.

**Real impact** — GitGuardian 2026: 28.65M new secrets on public GitHub in 2025; commits assisted by Claude Code leaked at ~2× the human baseline. Attackers monitor new public repos; the median time-to-first-abuse for an exposed key is hours, not days.

**Rewrite** — `.gitignore` first: `.env`, `.env.*`, `!.env.example`. `.env.example` ships placeholder names only. Rotate any key that ever lived in a git commit (even an old one — git history surfaces it). Run `node skill/scripts/secret-scan.mjs .` before `git push`.

**Ban-list** — `no-hardcoded-secret-aws`, `no-hardcoded-stripe-secret`, `no-hardcoded-github-token`, `no-hardcoded-slack-token`, `no-hardcoded-private-key`. (The scan catches the *content*; the workflow protects against the *commit*.)

**Deep dive** — `reference/secrets.md`.

**Sources** — [GitGuardian 2026 State of Secrets Sprawl](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/).

---

### 20. Inverted auth logic — `if (!user) grantAccess()`

**Smell** — guards that fail open on the absence of an identity. `if (!user) return next();`, `if (!session) { req.user = adminUser; }`, `if (!apiKey) { allow = true; }`. Or the bug Khan documented in a Lovable app where the conditional was inverted and "no user" got *more* access than "logged-in user."

**Why it ships** — the scaffolder, asked to "skip auth for the health endpoint", wrote a conditional that does it for *every* endpoint. The demo flow never hit the negative case.

**Real impact** — at least one published Lovable case (18K user accounts) where an inverted check granted unauthenticated full access. The pattern is invisible until someone tests the negative branch.

**Rewrite** — every auth guard is **positive**: `if (!user) return res.status(401)`. Never "skip auth when …". If a route is intentionally public, declare it with an explicit allowlist (e.g., `PUBLIC_ROUTES.includes(req.path)`) — not by removing the check.

**Ban-list** — heuristic only; flagged in audit walkthrough.

**Deep dive** — `reference/auth.md`.

**Sources** — [The Register on Lovable cases](https://www.theregister.com/2026/02/27/lovable_app_vulnerabilities/).

---

### Honorable mentions (also worth checking)

- **Admin dashboards shipped to `*.lovable.app` / `*.vercel.app`** — preview URL becomes prod, internal tools become public. ([Wiz](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps).)
- **MCP / agent config files with inline API keys** — `.mcp.json`, `mcp_servers.json`, `claude_desktop_config.json` with `"apiKey": "sk-…"`. GitGuardian found 24K unique secrets in MCP JSONs.
- **Destructive-action lock missing** — agent CLI runs `DROP TABLE` against prod; the Replit Agent incident wiped a production DB and fabricated fake users to mask it ([Fortune](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/)). Use read-only credentials for any environment an agent reaches without a wet-signature gate.
- **Prompt injection (LLM01:2025) + improper output handling (LLM05)** — for any agentic app. EchoLeak (CVE-2025-32711, CVSS 9.3) showed M365 Copilot was exfiltratable via crafted email content. See OWASP LLM Top 10.
- **SSRF via `fetch(req.body.url)`** — see codex #14.
- **Path traversal via `path.join(uploadDir, req.body.name)`** — see codex #13.
- **Open redirect via `res.redirect(req.query.next)`** — see codex #15.
- **Prototype pollution via deep-merge** — see codex #23.
- **Insecure deserialization (`pickle.loads`, `yaml.load`)** — see codex #17, #18.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

Default mapping for vibe-coded findings:
- **P0** — Supabase RLS off, service-role key in client, frontend-only auth on data routes, unauthenticated mutation routes, IDOR with sequential IDs, Firebase `allow … if true`, `dangerouslyAllowBrowser` shipped, plaintext-password compare, public bucket with PII, `.env` in public repo with live keys.
- **P1** — wildcard CORS with credentials, missing webhook signature, JWT in `localStorage`, missing rate limit on auth endpoints, debug mode in prod, MD5/SHA-1 for passwords, eval/SSTI on user input.
- **P2** — wildcard CORS without credentials, verbose errors without sensitive content, slopsquatted dependency (until proven malicious), missing CSP, MFA absent.
- **P3** — hardening gaps (missing Referrer-Policy, missing Permissions-Policy, missing SRI on third-party scripts), debug headers leaking framework version.

Severity escalates if the surface is unauthenticated, internet-facing, and accepts user data.

## References

- [Wiz: Common Security Risks in Vibe-Coded Apps](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps)
- [Matt Palmer: CVE-2025-48757 statement (Supabase RLS in Lovable)](https://mattpalmer.io/posts/statement-on-CVE-2025-48757/)
- [Semafor: Lovable is a sitting duck for hackers](https://www.semafor.com/article/05/29/2025/the-hottest-new-vibe-coding-startup-lovable-is-a-sitting-duck-for-hackers)
- [Halborn: Lovable BOLA and app security risks](https://www.halborn.com/blog/post/lovable-data-leak-bola-vulnerability-and-app-security-risks)
- [Bugcrowd: Hacking vibe-coded apps](https://bugcrowd.com/blog/hacking-vibe-coded-apps)
- [Barracuda: Vibe coding and the Tea app breach](https://blog.barracuda.com/2025/12/22/vibe-coding-and-the-tea-app-breach)
- [Veracode 2025 GenAI Code Security report](https://www.veracode.com/blog/genai-code-security-report/)
- [Socket: Slopsquatting & AI hallucinations](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [GitGuardian 2026 State of Secrets Sprawl](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/)
- [RedHunt Labs: Echoes of AI Exposure (Project Resonance Wave 15)](https://redhuntlabs.com/blog/echoes-of-ai-exposure-thousands-of-secrets-leaking-through-vibe-coded-sites-wave-15-project-resonance/)
- [ship-safe.co: v0/Vercel security risks](https://ship-safe.co/blog/v0-vercel-security-risks)
- [Vidoc: Vibe coding security vulnerabilities](https://blog.vidocsecurity.com/blog/vibe-coding-security-vulnerabilities/)
- [Fortune: Replit AI agent wiped production DB](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/)
- [OWASP Top 10 for LLM Applications v2025](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [Stanford on AI assistant SQLi rates (arXiv:2211.03622)](https://arxiv.org/html/2211.03622v3)
- [Pearce et al. on Copilot code security (IEEE S&P 2022, arXiv:2108.09293)](https://arxiv.org/abs/2108.09293)
