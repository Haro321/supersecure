# Fix — iterative group-by-group fix loop

## What it is

`fix` is the iterative bulk-fix runner. It consumes `.supersecure/findings.jsonl` (produced by `init` or `audit`), groups findings by the related topic doc, and walks through the groups **one at a time**, fixing every finding in each group before moving to the next — rescanning after each group so progress is verified, not assumed.

Distinct from `harden`:
- `harden` is single-finding-focused (a specific bug; a specific surface).
- `fix` is whole-codebase, iterates until `findings.jsonl` is empty or no progress is made between iterations.

Distinct from `audit`:
- `audit` reports findings (and the rubric score) but does not change code.
- `fix` changes code, then re-runs the relevant scanners to confirm.

The contract: `fix` never claims to be done until the next `scan-all` returns zero findings of the severities it was asked to address — or until a stuck round (no count change between iterations) demands human input.

## How it fails

When skipped or run carelessly:

1. **Drift between findings file and code.** A `findings.jsonl` from yesterday's `audit` doesn't reflect today's commits. `fix` always re-runs `init`'s scan step at the start to refresh the input.
2. **Single-pass illusion.** A naive "fix all findings" pass can introduce *new* findings — a fast hash swap that also drops a downstream call site, a CORS allowlist that breaks a worker, etc. Without re-scan, the new finding is silent.
3. **Wrong-order fixing.** Patching XSS before fixing the auth bypass that puts the user in the admin UI in the first place is wasted effort — you'd re-write the XSS guard around code that gets removed when the auth bypass is closed. `fix` orders groups by severity (P0 first), then by load-bearing-ness (auth before output encoding, secret rotation before bug fixes).

## How to detect

A run of `fix` is needed when:
- `init` or `audit` has just written a non-empty `.supersecure/findings.jsonl`.
- The user explicitly asks to "fix everything found" / "harden the whole codebase" / "go group by group".
- A re-run of `init` reports finding counts above a threshold the project has agreed to (e.g., "no P0/P1 may be open at merge time").

## How to fix (the fix flow itself)

### Step 1: Refresh the findings file

Re-run the scan rather than trust a possibly-stale `findings.jsonl`:

```
node skill/scripts/scan-all.mjs <root> --out .supersecure/findings.jsonl --no-deps
```

Read the resulting JSONL into memory. If it's empty, report "no findings — nothing to fix" and stop.

### Step 2: Group findings by `related` (topic doc)

Bucket each finding by its `related` field (e.g., `reference/xss.md`, `reference/auth.md`, `reference/secrets.md`). Findings with `related: null` go into a `_unspecified` bucket, addressed last.

Sort the groups by:
1. **Severity ceiling** — the highest severity in the group (P0 group first).
2. **Load-bearingness** — when severity ties, prefer the order:
   - `auth.md` (auth bypass blocks everything downstream)
   - `secrets.md` (rotation must happen before re-deploy)
   - `crypto.md` (key/hash changes invalidate cached tokens)
   - `injection.md` / `xss.md` / `csrf.md` (input/output controls)
   - `cors.md` / `csp.md` / `headers.md` / `cookies.md` / `tls.md`
   - `rate-limit.md` / `logging.md` / `infra.md`
   - `supply-chain.md` / `deps.md`
   - `vibe.md` / `codex.md` (catalog refs — usually duplicated by topic refs)

Report the planned order to the user before starting:
```
Plan: 5 groups, 21 findings →
  1. auth.md         — 6 findings (P0: 3, P1: 2, P2: 1)
  2. secrets.md      — 4 findings (P0: 4)
  3. injection.md    — 3 findings (P0: 1, P2: 2)
  4. ssrf.md         — 4 findings (P1: 1, P2: 3)
  5. supply-chain.md — 4 findings (P3: 4)
```

### Step 3: For each group, in order:

#### 3a. Load the topic doc

Read `skill/reference/<topic>.md` once for the group. Internalize the canonical fix patterns and stack-specific snippets relevant to the project.

#### 3b. Iterate findings in the group

For each finding (P0 first within the group):

1. **Read the actual file + line.** Don't fix from the snippet alone — the snippet is a smell, the file context determines the rewrite.
2. **Classify** as auto-fixable / semi-auto / manual-only (see `harden.md` Step 7 for the classification table).
3. **For auto-fixable** (mechanical rewrite — `Math.random()` → `crypto.randomBytes(...)`, `cors({ origin: true })` → explicit allowlist, etc.): apply the Edit. Use the smallest possible diff. Don't reflow surrounding code.
4. **For semi-auto** (rewrite needs a value the code doesn't carry — e.g., a Supabase RLS owner column, a CORS allowlist of origins): apply a working template with a `TODO(supersecure): <what's needed>` comment, and append the same TODO to `.supersecure/manual-fixes.md` with file:line + rationale.
5. **For manual-only** (multi-surface, irreversible, or judgment-required — rotate a live key, restructure password storage, rewrite git history): do NOT auto-edit. Append a detailed entry to `.supersecure/manual-fixes.md` and skip.

#### 3c. Mark the finding closed in `findings.jsonl`

Append a close line to the file (don't delete the original — they accumulate as an audit trail):

```json
{"id":"<finding-id>","ts":"<now>","status":"fixed|deferred|manual","commit":"<sha-or-uncommitted>","note":"<one sentence>"}
```

#### 3d. After every finding in the group is processed, re-scan just that group's scope

If the group is auth.md, re-run the scanners that produce auth findings (`ban-check` filtered for `related: reference/auth.md`). Confirm every auto-fixed finding's `id` is gone from the new scan. If a previously-fixed finding reappears, surface it — the fix didn't take.

### Step 4: After all groups in this round, re-run full `scan-all`

```
node skill/scripts/scan-all.mjs <root> --out .supersecure/findings.jsonl --no-deps
```

Compare new count to start-of-round count.

- **Count dropped to zero.** Done. Report total fixed + total deferred + total manual; exit.
- **Count dropped but non-zero.** Loop to Step 2 with the new findings file — there may be *new* findings introduced by your fixes (or findings that depended on now-removed code).
- **Count unchanged across two consecutive rounds.** Stop. Report the stuck findings + their classification + why they need human attention. Don't loop indefinitely.

### Step 5: Final report

Always render at the end:

```
Fix complete:
  - Auto-fixed:       <N>
  - Semi-auto + TODO: <M>
  - Manual-pending:   <K> (see .supersecure/manual-fixes.md)
  - Remaining open:   <R>
  - Iterations run:   <I>
```

If `R > 0`, link the user at `.supersecure/manual-fixes.md` and stop. The skill does NOT rotate live secrets, rewrite git history, push, or deploy — these are explicit operator actions.

## Refuse to bulk-fix anything you can't undo

Same refusals as `harden`:
- Never `git filter-repo` / BFG (history rewrite).
- Never rotate live secrets via vendor API.
- Never `rm`, `git reset --hard`, `git push --force`.
- Never edit dependency lockfiles in bulk-fix (a `npm audit fix --force` belongs to `deps`, not `fix`).
- Never edit a file outside the project root.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

`fix` itself isn't a finding, but the *quality of its run* maps to:
- **P0 outcome**: a P0 finding "fixed" by `fix` re-appears in the post-fix scan → the fix is bad; the bypass remained. Treat the outcome as a P0 incident on the fix run; the original P0 is still open.
- **P1 outcome**: a fix introduces a new finding of severity ≥ original. Roll back the patch; document; manual review.

## References

- [The harden bulk-fix mode](harden.md) — `fix` is the loop wrapping `harden --from`.
- [The init full-scan flow](init.md) — produces the `findings.jsonl` input.
- [The audit rubric](../../SECURITY.md#audit-rubric) — score before and after to quantify the run's impact.
