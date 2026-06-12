# Threat model

STRIDE walkthrough for a new feature, a new service, or an existing system that's never had one. Use it *before* code on greenfield work, and *after* code on systems where the trust assumptions were never written down.

## What it is

A structured exercise: identify trust boundaries, draw the data flow, walk STRIDE per component, prioritize mitigations. The output is `.supersecure/threatmodel.md` (or a per-feature variant under `.supersecure/feature-models/<name>.md`).

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

## How it fails

The failure modes of bad threat modeling:

1. **Component-free abstraction.** "Users can spoof other users." OK, where? On `/login`? On the session cookie? Without naming the component, you can't mitigate. Tie every STRIDE entry to a concrete component or data flow.
2. **Boil the ocean.** The model lists every possible bad thing across every component. The team reads it, gets overwhelmed, files it. Prioritize: 5 mitigations matter; 50 don't.
3. **Trust the architecture diagram.** A box-and-arrow diagram that says "Web → API → DB" is not a trust boundary diagram. Mark *where attacker stops being trusted* — that's the boundary, not the wire.
4. **Skip the "we accept this risk" entries.** Real systems accept some risk (e.g. "users with admin tokens can do anything those tokens authorize — we're not designing around compromised admin"). Write it down or future-you will re-litigate.

## How to detect

This is a process workflow, not a static-check. But to seed it:

Static (source review):
- Run `node .claude/skills/supersecure/scripts/context.mjs .` — surface the stack and detected route layer.
- Read the auth-flow file(s). Note: who can authenticate, how, what they see post-auth.
- Read the deployment config (Dockerfile, vercel.json, k8s manifests). Note the perimeter: WAF? load balancer? bastion? direct exposure?

Live: not part of threat-modeling. Live probing comes after the model identifies an exposed surface.

## How to fix

(Threat-model produces the model. The "fix" is applying the prioritized mitigations via `harden`.)

### Step 1: Define the scope

What are you threat-modeling? Pick one:

- **A single feature** ("the new file-upload flow") — scope to that.
- **A service / app** ("the customer-facing API") — scope to that.
- **The whole system** — only do this if it's small. For larger systems, do per-service models.

Write the scope as one sentence and stick to it. Scope creep is the #1 reason threat models stall.

### Step 2: Identify assets (the crown jewels)

What does an attacker want? Enumerate:

- **Authentication credentials** (passwords, JWTs, OAuth tokens, API keys).
- **PII** (emails, names, addresses, payment data, health data).
- **Business data** (orders, internal documents, customer lists).
- **Infrastructure access** (SSH keys, cloud API keys, secret manager access).
- **Reputation** (the ability to send messages from your domain, post to your blog, etc.).

Tier them: which are crown jewels (compromise = company emergency), which are merely sensitive.

### Step 3: Draw the data flow diagram

Use markdown (ASCII OK). Include:

- **External actors** (users, partners, attackers).
- **Trust boundaries** (where attacker stops being implicitly trusted).
- **Data stores** (DB, cache, object storage).
- **Processes** (web server, API server, worker, scheduler).
- **Data flows** (which actor sends what to which process, going through which boundary).

Example for a small app:

```
[ User ] -- HTTPS --> [ CloudFlare WAF ] === BOUNDARY ===> [ Web (Express) ] -- TCP --> [ Postgres ]
                                                                  |
                                                                  +--> [ Redis (sessions) ]
                                                                  |
                                                                  +-- HTTPS --> [ Stripe API ]   (external)
```

Mark the BOUNDARY. Mark anything crossing the boundary as a STRIDE target.

### Step 4: STRIDE per component

For each component and each data flow crossing a trust boundary, walk STRIDE. For each letter, ask:

- **Spoofing.** Can the attacker pretend to be a legitimate user / service / process here?
- **Tampering.** Can the attacker modify the data in transit or at rest?
- **Repudiation.** Can the attacker do something and deny it (because logging is missing or weak)?
- **Information disclosure.** Can the attacker read data they shouldn't?
- **Denial of service.** Can the attacker crash, exhaust, or slow the system?
- **Elevation of privilege.** Can the attacker move from one role to a higher role?

You don't have to populate every cell. Focus on the cells that map to plausible attacks against your stack.

Example STRIDE for "Web → Postgres" flow:

| Threat | Possible? | Mitigation |
|---|---|---|
| Spoofing | Yes — if DB doesn't require TLS + cert auth | Postgres TLS with client certs |
| Tampering | Yes — if DB user has too-broad GRANTs | Per-service DB user; row-level security on multi-tenant tables |
| Repudiation | Partial — DB logs but no audit_logs in app | Add audit_logs table for sensitive ops |
| Info disclosure | Yes — SQL injection at app layer | Parameterized queries (see `injection.md`) |
| DoS | Yes — unbounded queries | Query timeout + connection pool cap |
| EoP | Yes — if app uses superuser DB role | Per-app role with least-privilege grants |

### Step 5: Prioritize mitigations

Rank by (Impact × Likelihood) ÷ Cost. Don't ship all of them at once.

- **Impact:** if this threat materializes, how bad? (Map to severity: P0/P1/P2/P3.)
- **Likelihood:** how attractive is this to an actual attacker? How easy to exploit?
- **Cost:** how much work is the mitigation?

Output a top-5 mitigation list. The rest goes into a backlog section ("accepted risk: low priority").

### Step 6: Write `.supersecure/threatmodel.md`

Structure:

```markdown
# Threat model — <scope>

Last reviewed: <date>
Owner: <team or person>

## Scope

<one paragraph>

## Crown-jewel assets

<bulleted list>

## Data flow

<ASCII DFD>

## Trust boundaries

<bulleted list with brief description of each>

## STRIDE matrix

<table or per-component subsections>

## Top mitigations

1. <P? — description — owner — target sprint>
2. ...

## Accepted risk

<things explicitly chosen not to address, and why>

## References

- Prior versions: <git log of this file>
```

### Step 7: Re-review on cadence

Threat models go stale. Trigger a re-review when:

- The architecture changes (new service, new external integration).
- A new tier-of-data arrives (e.g. now storing payment info).
- A vulnerability is reported in a similar product (re-read STRIDE through the lens of that attack class).
- Every 12 months, regardless.

## Severity criteria

Threats identified in the model are themselves not findings — they're hypotheticals. When one materializes into a real bug, tag it from the [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder) per the normal rules.

Mitigations in the prioritized list inherit the tier of the threat they address. A P0 mitigation should be in progress; a P3 mitigation can wait.

## References

- Microsoft STRIDE — <https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats>
- OWASP Threat Modeling Cheat Sheet — <https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html>
- Threat Modeling Manifesto — <https://www.threatmodelingmanifesto.org/>
- Shostack, *Threat Modeling: Designing for Security* (2014)
- `SECURITY.md` — local
