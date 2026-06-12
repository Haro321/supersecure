# Triage

A reported vulnerability arrives — from a bug bounty, an internal hand-off, a customer security email, or a security tool. `triage` is the workflow for turning that report into a severity tier, a blast-radius estimate, a containment plan, and a routing decision.

## What it is

The intake workflow. It does not fix the bug; it decides:

1. Is this real? (Reproduce it.)
2. How bad? (Tier P0/P1/P2/P3.)
3. How wide? (Blast radius — who's affected and over what window.)
4. How to contain *now*? (Stop-the-bleeding before fix.)
5. Who fixes it, and when?
6. Disclosure timeline (if external reporter).

For an actively-exploited bug, escalate to `incident` after the containment step.

## How it fails

The failure modes of bad triage:

1. **Trust the reporter's tier.** A bounty hunter says "P0 RCE." It turns out to be a self-XSS in an admin-only surface — closer to P3. Always re-derive the tier from your own threat model.
2. **Fail to reproduce.** Tier the bug from the description alone; the description is wrong; the fix is wrong; the report stays open. Reproduce first, then tier.
3. **Skip blast radius.** Tier the bug correctly but don't estimate who's affected over what window. The team can't decide whether to notify users without that number.
4. **Containment after fix.** The fix is two weeks out; the bug is exploitable today. If you have a containment lever (feature flag, WAF rule, kill switch on the affected route), pull it now. Don't wait for the proper fix.

## How to detect

This isn't a detection workflow — the report is the trigger. But to validate it:

Static (source review):
- Read the file path the reporter named. Confirm the pattern they described.
- Cross-reference against `SECURITY.bans.json` — is this a known pattern with a known fix?
- Check git history: when was the vulnerable line introduced? (Tells you the exposure window.)

Live: only if the reporter included a reproducible URL/payload AND you have authorization. If the bug is in your own infrastructure, fine. If it's an external reporter giving you steps against your prod — verify the file gate (`.supersecure/authorized-targets.txt`) lists your prod origin before re-running their steps.

## How to fix

(Triage doesn't fix. The fix is routed to the matching `harden` after triage.)

### Step 1: Capture the report

Record verbatim:
- Who reported (internal team, bug bounty, customer, scanner).
- When (timezone).
- What (their description, copied — don't summarize away detail).
- Repro steps as given.
- Any PoC / payload they provided.

Save to `.supersecure/findings.jsonl`:

```json
{"id":"<slug>","reported_by":"...","reported_at":"<iso>","raw":"<their text>","tier":"pending","status":"intake"}
```

### Step 2: Reproduce

Don't tier from the description. Reproduce:

- If it's a code-pattern report ("string-concat SQL in `/api/search`"), grep for the pattern at HEAD. If it's there, you have it.
- If it's a runtime report ("send this payload to /search, get back another user's data"), reproduce locally if you can, against staging if you can't (file-gate permitting).
- If you can't reproduce, **say so**. Ask the reporter for clarification or a more concrete payload. Don't tier as P3 just to close it.

### Step 3: Tier

Use the [severity ladder in `SECURITY.md`](../../SECURITY.md#severity-ladder) verbatim. Run through the rules of thumb:

- Is it pre-auth or authenticated? (Pre-auth promotes one tier.)
- Single-user or mass impact? (Mass promotes.)
- Already exploited or theoretical? (Exploited stays at upper tier.)
- Does the threat model treat the affected surface as load-bearing? (Admin tools matter less than checkout; checkout matters less than auth.)

Tag the tier and write down the *reasoning* — not just "P1". A future you (or auditor) will ask why.

### Step 4: Blast radius

Estimate:
- **Who could be affected?** All users? Authenticated users? Only admins? A specific cohort (free-tier, EU, mobile)?
- **What's the exposure window?** When did the vulnerable code ship? Run `git log -p -S '<vuln-line>'` to find the commit. If it's been live for a year, the window is a year.
- **Was it exploited?** Check logs for the pattern. (If logs don't show it, say so — "I checked X log; it doesn't show this pattern. Logs only retain N days.")

Write this up in two or three sentences. The product team uses this to decide notification.

### Step 5: Containment

If the fix is more than a few hours away, pull a containment lever now. Options:

- **Feature flag off.** If the surface is gated by a flag, flip it for affected cohorts.
- **WAF rule.** If you run a WAF (Cloudflare, AWS WAF, Akamai), drop a rule blocking the specific payload shape.
- **Route disable.** Comment out the route or return 503; document in the incident channel.
- **Auth gate up.** If the bug only works pre-auth, add an auth requirement to the route. Cheap and effective.
- **Rate limit.** If the bug needs many requests to be useful (account enumeration, brute force), tighten the limit to 1/min.

Document the containment lever in the finding. It's reversible; the fix is permanent.

### Step 6: Route the fix

Hand off:
- File the bug in your tracker. Title format: `[P<tier>] <short description>` so it sorts correctly.
- Assign to the team that owns the affected surface. Auth bugs → identity team. Payments → billing. UI → frontend.
- Set a target by tier:
  - **P0** — patched today; emergency change ticket.
  - **P1** — this sprint.
  - **P2** — next sprint.
  - **P3** — quarterly tech-debt batch.
- Route the fix-execution to `/supersecure harden <slug>`.

### Step 7: Disclosure (external reporter only)

If the reporter is external:
- Acknowledge receipt within 24h. Don't tier or commit to a fix date yet.
- Set expectations: *"We're reproducing; will follow up by `<date>` with a tier and timeline."*
- Tier-by-tier disclosure window (industry norm; adapt to your policy):
  - **P0** — disclosure window 30 days from fix.
  - **P1** — 60–90 days.
  - **P2–P3** — 90+ days, often coordinated.
- After fix, ask if they want credit in a public advisory.

### Step 8: Close the finding

Update `.supersecure/findings.jsonl` with tier, blast radius, containment, fix routing, and disclosure plan. When the fix lands, append a `{"id":"<slug>","status":"closed","fix_commit":"<sha>"}` entry.

## Severity criteria

Triage assigns a tier from the [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder) — does not redefine. Be severity-honest:

- A reporter's stated tier is input, not gospel.
- "Looks scary" is not a tier; cite the criteria.
- If two tiers fit, pick the upper one and document the case for downgrading separately.

## References

- ISO/IEC 30111 (Vulnerability handling) — <https://www.iso.org/standard/53231.html>
- ISO/IEC 29147 (Vulnerability disclosure) — <https://www.iso.org/standard/72311.html>
- CERT/CC coordinated disclosure — <https://vuls.cert.org/>
- `SECURITY.md` — local
