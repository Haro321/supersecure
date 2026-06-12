# Review

Lighter, targeted version of `audit`. Use it on a single file, a single function, or a current diff — cheaper, faster, same severity vocabulary.

## What it is

A focused security pass over a small target. The shape of the output matches `audit` (findings tagged P0–P3, routed to `harden`), but the scope is tighter and the 5-dimension rubric is *not* applied — there's not enough surface in a single file to score it meaningfully.

When to use `review` vs `audit`:

| Situation | Verb |
|---|---|
| "I just opened a PR, can you look at it?" | `review` |
| "I added a new endpoint, sanity-check it." | `review` |
| "How does our whole posture look?" | `audit` |
| "We're prepping for a SOC2; do the works." | `audit` |
| "I'm worried about this one file." | `review` |

## How it fails

The failure modes specific to `review`:

1. **Context-free finding.** The reviewer flags a missing `Helmet()` call in a file that's a Lambda handler — Helmet doesn't fit the runtime. Always check the file's role before flagging.
2. **Over-scoping.** The user asked you to review `auth.ts`; the reviewer wanders into `db.ts` and never finishes the original target. Stay scoped; note "also worth checking" instead of doing it.
3. **Missing the diff context.** When reviewing a diff, the diff'd lines might look fine in isolation but reintroduce a problem the surrounding code already solved. Read the file, not just the patch.

## How to detect

Static (source review):
- `node .claude/skills/supersecure/scripts/ban-check.mjs <file-or-dir>` — fast pattern hits over the target.
- `node .claude/skills/supersecure/scripts/taint-grep.mjs <file-or-dir>` — source→sink scan.
- `node .claude/skills/supersecure/scripts/secret-scan.mjs <file-or-dir>` — leaked credentials.

Live: not part of `review`. If a finding requires live verification, route to `probe`.

## How to fix

(Review reports; `/supersecure harden <slug>` fixes.)

### Step 1: Confirm the target

If the user said "review my PR," ask for:
- The branch / PR number, OR
- A list of changed files, OR
- The output of `git diff main` they want reviewed.

Don't guess. A review of the wrong files is wasted effort.

### Step 2: Read the target in full

For each file in scope:
- Read the full file (not just the diff).
- Trace each user-input source (request body, query params, file uploads, message queue input) to its sinks.
- Note auth state: which routes are unauthenticated, which gate on session, which gate on RBAC.

### Step 3: Run the static helpers

The three scripts above. JSON output, aggregate by family.

### Step 4: Apply the ban list

Every hit on `SECURITY.bans.json` (via `ban-check.mjs`) is a finding. Don't suppress; if a ban hits but is a false positive, flag it explicitly: *"Ban `<id>` hit at `<file:line>` — false positive because `<reason>`. Adding a one-line `// supersecure:allow <id> — <reason>` comment will silence it."*

(The allow-comment mechanism is by convention; it's not enforced by the script today. The convention lets future scans skip the hit, and a teammate reading the code knows why.)

### Step 5: Generate the report

The structure is simpler than `audit`:

#### Summary

- Files reviewed: N
- Findings: P0 × A, P1 × B, P2 × C, P3 × D

#### Findings (P0 first)

For each:
- **[P?] Title**
- **Location:** file path:line range
- **Family:** (one of the 8 in `SECURITY.md`)
- **Why it matters:** one or two sentences
- **Suggested fix:** one or two sentences, OR `→ /supersecure harden <slug>`

#### Worth looking at next

If something flagged your attention but is out of scope, list it tersely. Do not chase.

### Step 6: Stack-specific fix snippets

When a finding has a clean stack-specific fix, include the snippet inline. Don't make the user follow a link for a one-line change.

**Express:**
```js
// Replace string-concat SQL with parameterized:
db.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
```

**Next.js (App Router):**
```ts
// In a Server Action, validate inputs with Zod before use:
import { z } from 'zod';
const Body = z.object({ email: z.string().email(), code: z.string().length(6) });
const { email, code } = Body.parse(await req.json());
```

**Django:**
```python
# Parameterized queryset; never .raw with f-strings:
User.objects.filter(id=request.GET['id'])  # safe
# NOT: User.objects.raw(f"SELECT * FROM users WHERE id = {request.GET['id']}")
```

**FastAPI:**
```python
# Use a Pydantic model for the body; reject extras:
class LoginIn(BaseModel):
    email: EmailStr
    password: SecretStr
    model_config = {"extra": "forbid"}
```

**Rails:**
```ruby
# ActiveRecord placeholders; never string-interpolate user input:
User.where("email = ?", params[:email])
# NOT: User.where("email = '#{params[:email]}'")
```

**Spring:**
```java
// Use Spring Data with method-name queries or @Query with named params:
@Query("SELECT u FROM User u WHERE u.email = :email")
Optional<User> findByEmail(@Param("email") String email);
```

## Severity criteria

Same as audit. Cite the [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder) by tier name. No new tiers.

A `review` typically produces fewer findings than `audit` (smaller target). If a `review` of a single file produces 10+ findings, it likely means the surrounding code has the same problems — escalate to `audit`.

## References

- OWASP Code Review Guide — <https://owasp.org/www-project-code-review-guide/>
- CWE/SANS Top 25 — <https://cwe.mitre.org/top25/>
- `SECURITY.md` — local
