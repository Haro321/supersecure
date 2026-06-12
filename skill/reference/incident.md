# Incident

Live incident response. Use this when a security issue is **actively being exploited**, or strongly suspected. This is the workflow for stopping the bleeding, not for grading the bug.

For *reported* (not actively exploited) bugs, use `triage` instead.

## What it is

The four-phase NIST IR loop, adapted: **Containment → Eradication → Recovery → Lessons learned.** Plus the comms thread: who needs to know, in what order, and what gets said publicly.

This workflow runs in elevated-urgency mode. Decisions get made on minutes-to-hours, not days. Document the timeline as you go — postmortems live or die on the timeline log.

## How it fails

The failure modes of bad incident response:

1. **Skip containment to chase forensics.** The attacker is still in; you spend an hour tracing how they got in; meanwhile they exfiltrate. Contain first, investigate second.
2. **Eradicate before scoping.** You see an indicator (a malicious IP), block it, declare resolved. Two days later you find a webshell on a different host. Always scope before eradicating — find every foothold, then close them simultaneously.
3. **Tell no one.** The legal team finds out about your breach from a press call. Notify per your IRP within the first hour; surprise is worse than scope.
4. **Tell too many too soon.** You broadcast "we're under attack" in #engineering; somebody screenshots to Twitter. Use a small, named comms channel with controlled escalation.
5. **No timeline.** The postmortem is "we noticed it Tuesday, fixed it Friday." That's useless for prevention. Stamp every decision with `<time>: <who> did <what> because <why>`.

## How to detect

Detection happens upstream (SIEM alerts, customer reports, monitoring). When you start this workflow, the incident has already been detected. The workflow is what you do next.

Static (post-detection):
- Pull the git history of the vulnerable code (`git log -p -S '<suspicious pattern>'`).
- Run `node .claude/skills/supersecure/scripts/ban-check.mjs <affected-dir>` — see if other known-bad patterns also exist.
- Run `node .claude/skills/supersecure/scripts/secret-scan.mjs <affected-dir>` — credential exposure often accompanies other incidents.

Live: only in the context of incident forensics, and only against your own systems. Authorization is implicit (you own the system; you've activated IR). Document what you queried; don't probe randomly.

## How to fix

### Step 0: Open the timeline

Before doing anything else, start a timeline log. Append every decision with a timestamp. This log feeds the postmortem and (if required) the regulatory notification.

```
HH:MM TZ - <action> by <person> — <reason>
```

### Step 1: Confirm the incident is real

False positives waste reaction. Confirm in 5–15 minutes:

- Is the indicator (failed-login burst, unexpected DB query, customer report) consistent with a real attack vs benign anomaly?
- Has the same indicator appeared in routine load tests, monitoring sweeps, or pentests?
- If unsure, *escalate as if real* — but tag the timeline as "suspected" until confirmed.

### Step 2: Containment

Stop the bleeding. Pick the smallest containment lever that works:

- **Block the attacker.** If you have an IP / token / cookie / session identifying them, revoke it. Add a WAF rule.
- **Disable the surface.** If a route is being abused, return 503 or feature-flag off. Document.
- **Rotate the credential.** If an API key / DB password / signing key is implicated, rotate now. Don't wait for the fix.
- **Cut external access.** If a vulnerable internal service is reachable from the internet because of a misconfig, restrict the LB / WAF until fixed.
- **Force re-auth.** If session tokens may be compromised, invalidate session store and force everyone to log in again. (Coordinate with comms.)

Containment doesn't have to be elegant. It has to stop the attack while you investigate.

### Step 3: Scope

Before eradication, find every foothold:

- **Log analysis.** Search SIEM / logs / DB query log for the attacker's pattern across the relevant time window. Don't assume you found the first instance.
- **Lateral movement.** If the attacker compromised a service account, look for that account's activity on adjacent systems.
- **Persistence.** Webshells, cron jobs, modified bashrc, SSH key insertions, modified container images. Anything that survives a restart.
- **Exfil estimate.** What data could the attacker have read in their dwell time? Quantify (rough order of magnitude is fine).

### Step 4: Notification — internal

Within the first hour:

- **Engineering on-call** for the affected service.
- **Security lead** (or designated incident commander).
- **Legal.** They start the regulatory-clock analysis. GDPR's 72-hour clock starts at "becoming aware," not at "concluding investigation."
- **Comms / PR lead.** They prepare a holding statement.
- **CEO / executive sponsor.** Brief; don't drown them in detail.

Use a dedicated comms channel for the incident (named `#sec-incident-<date>` or similar). Lock its membership.

### Step 5: Eradication

Now close every foothold simultaneously. If you close them piecemeal, the attacker reacts:

- Apply the code fix (route through `harden`).
- Rotate every credential that may have been exposed (broaden the radius — assume more was reachable than you proved).
- Remove any persistence mechanisms found in scoping.
- Patch any vulnerable infra (OS, container base images, deps).
- Re-deploy clean (don't trust the running image).

### Step 6: Recovery

Bring service back up:

- Lift containment one piece at a time. Monitor for re-exploitation.
- If you forced re-auth, communicate why (a brief, calm public statement).
- Watch the dashboards for 24–48 hours longer than feels necessary.

### Step 7: Notification — external

If user data was or may have been accessed, notification rules apply:

- **GDPR (EU users):** 72 hours from awareness to supervisory authority; users notified if "high risk."
- **CCPA (California):** "without unreasonable delay" if PII accessed by unauthorized party.
- **State breach laws (US):** varies — your legal team owns the matrix.
- **PCI DSS (payment data):** notify acquirer and payment brand.
- **HIPAA (PHI):** 60 days; involve compliance officer.

Don't write the customer notification yourself. Legal + comms own the wording. Engineering provides the facts: what data, what window, what mitigation, what users should do.

### Step 8: Lessons learned

Within 7 days, write a blameless postmortem:

- **Timeline** — from the log you kept.
- **Root cause** — the underlying gap that allowed the attack. Not "the attacker exploited X" — that's the proximate cause. The root cause is what made X exploitable.
- **What worked** — explicit. Reinforce.
- **What didn't** — explicit, no blame.
- **Action items** — owned, dated, tracked. Add them as findings in `.supersecure/findings.jsonl`.

Update the threat model (`reference/threat-model.md`) to reflect the new threat reality.

## Severity criteria

By definition, an incident is at minimum P1 (something is actively wrong). The tier may rise as scope clarifies:

- Crown-jewel data exfiltrated → P0, treat as company-emergency.
- Subset of users affected; non-crown-jewel data → P1.
- Confirmed false alarm or contained-before-impact → reclassify and close.

Cite tiers from the [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder); don't redefine.

## References

- NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide) — <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf>
- SANS Incident Response — <https://www.sans.org/white-papers/33901/>
- ENISA Good Practice Guide for Incident Management — <https://www.enisa.europa.eu/publications/good-practice-guide-for-incident-management>
- GDPR breach notification — <https://gdpr-info.eu/art-33-gdpr/>
- `SECURITY.md` — local
