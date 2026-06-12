# Harden

Apply the hardening playbook to a specific finding or surface. This is the workflow that *fixes*, not just reports. Use it after `audit` or `review` produces findings, or directly when the user names a target.

## What it is

Take a finding (or a surface), produce the patch, validate the fix doesn't break the feature. Each finding routes through the topic-specific reference doc (`reference/xss.md`, `reference/jwt.md`, etc.) for the canonical pattern, then `harden` wraps the apply-and-verify loop.

## How it fails

The failure modes of hardening:

1. **Fix that breaks the feature.** Adding strict CSP without nonce'ing inline scripts breaks the page. Validate the fix by exercising the feature, not just compiling.
2. **Fix that masks the root cause.** Adding `try/catch { /* ignore */ }` around the line that crashed when a malicious input arrived hides the bug without fixing it. The next exploit just changes the trigger.
3. **Fix that creates a worse bug.** Replacing `eval(userInput)` with `new Function(userInput)` is the same vulnerability with a different word. Read the bans list before substituting.
4. **Local fix, global pattern.** The finding showed up in `auth.ts:42`, but the pattern (string-interpolated SQL) exists in five other places. Fix one, scan for the rest.

## How to detect

Static (source review):
- Re-run the ban-check / taint-grep / secret-scan from `audit`/`review` after applying the fix. The hit count should drop.
- Run `node .claude/skills/supersecure/scripts/ban-check.mjs <file>` against the patched file.

Live: if the finding had a live verification path (e.g. probing the headers your patch is supposed to add), re-probe (file gate permitting).

## How to fix

### Step 1: Confirm the finding

Re-read the finding. If it came from a prior `audit`, pull the entry from `.supersecure/findings.jsonl`. Confirm:
- The file path:line range still exists at HEAD.
- The pattern is still present (not already fixed by a teammate).
- The severity tier is still correct given current threat model.

If anything's stale, refresh before patching.

### Step 2: Read the topic-specific reference

Each finding routes to one of the topic docs:

| Family | Doc |
|---|---|
| XSS / output encoding | [`xss.md`](xss.md) |
| CSRF | [`csrf.md`](csrf.md) |
| SQL/NoSQL/cmd/XXE/pickle | [`injection.md`](injection.md) |
| SSRF / open redirect | [`ssrf.md`](ssrf.md) |
| Upload / path traversal | [`upload.md`](upload.md) |
| Crypto / hashing / randomness | [`crypto.md`](crypto.md) |
| JWT | [`jwt.md`](jwt.md) |
| OAuth | [`oauth.md`](oauth.md) |
| Auth flow / IDOR / MFA | [`auth.md`](auth.md) |
| Headers / CSP / CORS / cookies / TLS | [`headers.md`](headers.md), [`csp.md`](csp.md), [`cors.md`](cors.md), [`cookies.md`](cookies.md), [`tls.md`](tls.md) |
| Secrets / deps / supply chain | [`secrets.md`](secrets.md), [`deps.md`](deps.md), [`supply-chain.md`](supply-chain.md) |
| Logging / rate limit / privacy / infra | [`logging.md`](logging.md), [`rate-limit.md`](rate-limit.md), [`privacy.md`](privacy.md), [`infra.md`](infra.md) |
| API / mobile | [`api.md`](api.md), [`mobile.md`](mobile.md) |

Don't skip this. The canonical pattern is in the reference doc.

### Step 3: Sketch the patch

Before editing, draft the patch and run it past these gates:

1. **Does this fix the root cause, or mask the symptom?** If it's a `try/catch` around the failure mode, no.
2. **Does this introduce a different banned pattern?** Cross-check against `SECURITY.bans.json`.
3. **Is the same pattern present elsewhere?** Grep the codebase for the same construct. If yes, batch the fixes.
4. **Does this break the feature?** Identify the test that exercises the patched code path. If no test, write one (or note the gap).

### Step 4: Apply the patch

Apply the canonical pattern from Step 2. The shape per family:

**XSS:**
- Replace `innerHTML =` with `textContent =`, or sanitize with DOMPurify *before* assignment.
- Replace `dangerouslySetInnerHTML` with rendered children, or sanitize first.
- For server-rendered HTML, ensure autoescape is on; remove `mark_safe` / `|safe` on values that touched user input.

**SQL injection:**
- Replace string interpolation with parameterized queries. Driver placeholder is `$1` (pg), `?` (mysql2), `:name` (sequelize bind), `?` (PDO), `?` (JDBC), `?` (psycopg).
- For ORMs, prefer method-name queries (`findByEmail`) or named parameters over raw SQL.

**JWT:**
- Pin `verify()` to an explicit algorithm whitelist: `{ algorithms: ['RS256'] }` (asymmetric) or `{ algorithms: ['HS256'] }` (symmetric). Never both. Never include `'none'`.
- Validate `exp`, `nbf`, `iss`, `aud`.

**CSRF:**
- Restore the framework default (`@csrf_protect`, `protect_from_forgery`, `csrf()` enabled). For bearer-only APIs, document why it's stateless and keep CORS allowlists tight.

**CORS:**
- Replace `origin: true` / `*` with an explicit allowlist:
  ```js
  cors({
    origin: (origin, cb) => {
      const allowed = new Set(['https://app.example.com', 'https://admin.example.com']);
      if (!origin || allowed.has(origin)) return cb(null, origin);
      return cb(new Error('Origin not allowed'));
    },
    credentials: true,
  })
  ```

**Crypto:**
- Replace `md5`/`sha1` for password hashing with `argon2` (preferred) / `bcrypt(cost=12)` / `scrypt`.
- Replace `Math.random()` for tokens with `crypto.randomBytes(32).toString('base64url')` (Node) / `secrets.token_urlsafe(32)` (Python).
- Replace `createCipher` with `createCipheriv` + AES-GCM.

**Secrets:**
- Rotate the exposed secret (the existing one is compromised).
- Move to env / secret manager.
- Confirm `.env` is `.gitignore`d.
- Run `git filter-repo` or BFG to scrub from history if it was ever pushed publicly.

### Step 5: Validate

- Re-run the static scan that found the issue. The hit should be gone.
- Run the test that exercises the patched code path.
- If live verification is possible (probe-auth gate permitting), re-probe.
- Append a finding-closed entry to `.supersecure/findings.jsonl`: `{"id":"<slug>","status":"fixed","commit":"<sha>","date":"<iso>"}`.

### Step 6: Look for the pattern globally

The fix you just applied probably has siblings. Grep the codebase for the same construct (e.g. `grep -rn 'jwt.verify' .`). If you find more, batch them in the same PR — same review surface, same risk class.

### Step 7: Bulk-fix mode — `harden --from .supersecure/findings.jsonl`

When `init` (or `audit`) has written a `findings.jsonl`, you can hand the whole file to harden:

```
/supersecure harden --from .supersecure/findings.jsonl [--severity P0|P1|P2|P3]
```

Workflow:

1. **Load**. Read `.supersecure/findings.jsonl` (one JSON object per line, schema in `reference/init.md` Step 6). Filter by `--severity` if supplied. Sort: severity (P0 first) → file → line.

2. **Group by `related`**. All findings with the same `related: "reference/<topic>.md"` get fixed together — one topic doc, one batch, one mental model. Load that topic doc once for the batch.

3. **Classify each finding as auto-fixable or manual-only.** Auto-fixable means a clean mechanical rewrite is available:
   - `no-eval` → swap for parser/lookup table (manual — needs intent).
   - `no-math-random-for-secrets` → swap `Math.random()` for `crypto.randomBytes(...).toString('base64url')` (**auto**).
   - `no-jwt-verify-without-algorithms` → add `{ algorithms: [...] }` arg (**auto** with one user-confirmed algorithm choice).
   - `no-cors-origin-true` → replace with explicit allowlist (**manual** — needs allowed-origin list).
   - `no-flask-debug-true` → replace `True` with `os.environ.get('FLASK_DEBUG') == '1'` (**auto**).
   - `no-supabase-rls-using-true` → propose `using (auth.uid() = <owner>)` but `<owner>` requires schema context (**semi-auto**).
   - `no-firebase-rule-allow-all` → propose `request.auth != null && request.auth.uid == X` but `X` requires the collection model (**semi-auto**).
   - `no-plaintext-password-compare` → multi-file restructuring (storage + verify + signup) — **manual**.
   - `no-jwt-in-localstorage` → multi-surface change (server cookie + client refresh flow) — **manual**.
   - Secret-scan hits (`aws-access-key`, etc.) → **manual** (must rotate the secret first; the code change is the second step).

4. **Apply auto-fixable patches** in a single working-tree edit pass. Use Edit (not Write) per file. After each patch:
   - Re-run `node skill/scripts/ban-check.mjs <file>` over just that file — confirm the targeted finding's `id` is gone.
   - If another finding appears in the same diff (e.g., your patch introduced a different issue), record it as a new line in `findings.jsonl` with `status:"introduced-during-fix"` and stop.

5. **Render a checklist for manual-only findings.** For each manual finding, write the user-facing checklist as `.supersecure/manual-fixes.md` with the file/line/snippet/recommended-rewrite from the related topic doc. Do NOT auto-edit; the manual finding by definition needs human judgment.

6. **Update `.supersecure/findings.jsonl`**. For each fixed finding, append a closing line: `{"id":"<finding-id>","ts":"<now>","status":"fixed","commit":"<sha-or-uncommitted>"}`. The original finding lines stay; the close lines accumulate. `audit` and `triage` read the latest status per `id`.

7. **Verify**. After the batch:
   - Re-run `node skill/scripts/scan-all.mjs <root> --no-deps` and compare the count. Auto-fixed findings should be gone; manual ones still present.
   - If there's a test suite, run the most-relevant tests (per file ownership in your project's CI config). Surface failures verbatim; do NOT auto-rollback unless the user asks.
   - Write a final summary: `N auto-fixed, M manual-pending, 0 new`.

8. **Refuse to bulk-fix anything you can't undo.** Never run irreversible operations as part of bulk fix:
   - Don't `git filter-repo` (history rewrite) — point user at the manual playbook in `reference/secrets.md`.
   - Don't rotate live secrets via API call — user must do this in the vendor console.
   - Don't delete files. Don't push.

The bulk-fix mode is a power tool: opt-in, by-severity-tier, with a final verification pass. The default of `harden` is still one finding at a time.

## Severity criteria

Hardening doesn't have its own severity — it operates against findings already tagged. After applying, the finding's status moves to `fixed`; the tier stays the same in the historical record.

If a patch is partial (e.g. you fixed two of four `jwt.verify` call sites), record it as `partial` and leave the open ones in the findings log.

## References

- OWASP Cheat Sheet Series — <https://cheatsheetseries.owasp.org/>
- OWASP Proactive Controls — <https://owasp.org/www-project-proactive-controls/>
- Per-family references in each topic doc
- `SECURITY.md` — local; ban list and severity ladder
