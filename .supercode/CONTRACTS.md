# `supersecure` — Cross-Agent Contracts

This file is the single source of truth for anything that crosses agent boundaries. If you're an agent and a fact you need lives here, **use this file's value verbatim, do not redefine**.

## 1. Severity ladder (defined by architect in `SECURITY.md`)

| Tier | Criteria |
|---|---|
| **P0** | Unauthenticated remote code execution; auth bypass; pre-auth IDOR / mass data exfil; cryptographic key or production secret in public repo; full account takeover via single request. **Drop everything; fix today.** |
| **P1** | Authenticated RCE; authenticated IDOR; XSS in auth/admin surface; CSRF on state-changing endpoint without protection; SQLi behind auth; missing HSTS on HTTPS-only site. **Fix this sprint.** |
| **P2** | Authenticated reflected XSS in low-traffic surface; weak hash on non-secret values; missing rate limits on non-auth endpoints; permissive CORS w/o credentials; mixed content warnings; missing `X-Content-Type-Options`. **Fix next sprint.** |
| **P3** | Hardening gaps that don't currently enable attacks: missing `Referrer-Policy`, missing `Permissions-Policy`, verbose error messages without sensitive content, outdated but non-vulnerable dep versions. **Track; fix opportunistically.** |

Every `reference/*.md` doc's "Severity criteria" section MUST reference this ladder by tier name, not redefine the criteria.

## 2. Audit rubric (5 dimensions × 0–4, total /20)

| Dimension | What's measured |
|---|---|
| **Surface** | Auth flow, input-handling surface, secrets exposure |
| **Defense** | Security headers, input validation, output encoding, rate limits |
| **Crypto** | TLS config, password hashing, randomness, key management |
| **Operations** | Logging, monitoring, audit trail, incident response readiness |
| **Supply chain** | Direct deps, transitive deps, third-party JS, SRI |

Scoring per dimension:
- **0** = absent (no controls at all)
- **1** = minimal (a few controls, many gaps)
- **2** = partial (most basics covered, notable gaps)
- **3** = strong (industry standard, minor gaps)
- **4** = exceptional (defense-in-depth, multiple overlapping controls)

Total → mapped to overall posture: 0–4 = critical, 5–9 = weak, 10–14 = adequate, 15–18 = strong, 19–20 = exceptional.

`reference/audit.md` MUST use this rubric verbatim.

## 3. Command vocabulary (22 verbs + 3 management)

These are the ONLY verbs. Adding a new verb means updating BOTH `command-metadata.json` AND `SKILL.md`'s command table AND creating a new `reference/{verb}.md`. Coordinate via the architect.

**Entry/workflow** (8): `review`, `audit`, `threat-model`, `harden`, `triage`, `incident`, `probe`, `init`
**Network** (5): `headers`, `csp`, `cors`, `cookies`, `tls`
**Auth** (3): `auth`, `jwt`, `oauth`
**Vulns** (5): `xss`, `csrf`, `injection`, `ssrf`, `upload`
**Hygiene** (4): `crypto`, `secrets`, `deps`, `supply-chain`
**Ops** (6): `rate-limit`, `logging`, `privacy`, `infra`, `api`, `mobile`
**Management** (2): `pin`, `unpin`

Folded-as-sections (NOT verbs, but topics covered inside other refs):
- `validate`, `escape` → sections in `xss.md`, `injection.md`, `ssrf.md`
- `authz`, `session`, `mfa`, `idor` → sections in `auth.md`
- `xxe`, `deserialization` → sections in `injection.md`
- `redirect` (open redirect) → section in `ssrf.md`

## 4. Reference doc template

Every `skill/reference/*.md` MUST follow this exact structure. The architect ships `reference/init.md` first as the canonical template; docs_1/docs_2 copy that shape.

```markdown
# <Title>

## What it is

One paragraph: what the topic is, in plain language.

## How it fails

Concrete attack patterns. At minimum 3 named attack scenarios per topic, each one sentence + a minimal proof snippet (input → outcome).

## How to detect

- **Static (source review)**: grep patterns, taint flows, signature greps. Cite the helper script if one exists: `node skill/scripts/<script>.mjs <args>`.
- **Live (probe)**: only if applicable AND gated by probe-auth. The exact curl/HEAD command.

## How to fix

Canonical pattern in plain language, then stack-specific snippets. Required stacks per doc: Express, Next.js, Django, Flask, FastAPI, Rails, Spring. Static-site and Go/.NET when relevant.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name. State which tier applies under which conditions.

## References

- OWASP: <link>
- CWE: CWE-<number>
- NIST / vendor docs as relevant
```

## 5. Helper script contract

Every script in `skill/scripts/*.mjs` MUST:

- Be Node ESM (`#!/usr/bin/env node`, `.mjs` extension).
- Accept arguments via `process.argv.slice(2)`.
- Print **valid JSON** to stdout (single object or array). Nothing else.
- Print human messages to stderr.
- Exit 0 on success (even when findings exist), 1 on script error (bad args, network failure for fetcher scripts).
- Be read-only — NEVER modify the user's filesystem outside `~/.claude/` (and only `pin.mjs` writes there).
- Use ONLY Node stdlib + `node:` builtins. No npm deps for v0.1.
- Document its CLI in a `# Usage:` comment at the top of the file.

The JSON output schema is documented per-script in `skill/scripts/README.md` (qa owns final review of these schemas for consistency).

## 6. Routing data (`skill/scripts/command-metadata.json`)

Architect owns this file. Schema:

```json
{
  "version": "0.1.0",
  "commands": {
    "<verb>": {
      "reference": "reference/<verb>.md",
      "category": "entry|network|auth|vulns|hygiene|ops|management",
      "blurb": "One-line description for routing menus.",
      "aliases": ["..."],
      "script": "scripts/<file>.mjs"   // optional
    }
  }
}
```

Every verb in the SKILL.md command table MUST appear here.

## 7. Authorization-gating contract (load-bearing)

- `skill/scripts/probe-auth.mjs <url>` is the ONLY way `probe.md` checks authorization. No agent re-implements the check.
- Output shape (stdout, exit 0):
  ```json
  {
    "authorized": false,
    "reason": "missing-file | stale-file | origin-not-listed | bad-url",
    "origin": "https://example.com",
    "expires_in_days": null
  }
  ```
- `SKILL.md` setup-gate step 5 (probe-only) MUST run `probe-auth.mjs` and refuse if `authorized: false`, with the exact quotable refusal message in SPEC.md §Authorization gating.
- `reference/probe.md` MUST repeat the refusal message verbatim.

## 8. Ban list contract

`SECURITY.md` ships the canonical ban list as a structured table (regex pattern, message, severity, related-doc). `ban-check.mjs` compiles patterns directly from a JSON sibling: `SECURITY.bans.json`. Architect owns both. Anyone referencing a banned pattern in `reference/*.md` MUST link to the row in `SECURITY.md`, not re-state the pattern.

## 9. Naming conventions

- File names: lowercase, hyphenated. `cors-eval.mjs`, not `corsEval.mjs`.
- Verb names in metadata + frontmatter argument-hint: lowercase, hyphenated. `threat-model`, not `threatmodel`.
- Severity tier names: capital P + digit. `P0`, not `p0` or `Sev-0`.
- Rubric dimension names: TitleCase singular. `Surface`, `Defense`, `Crypto`, `Operations`, `Supply chain`.
- Stack names in snippets: framework canonical capitalization. `Express`, `Next.js`, `FastAPI`, `Rails`, `Django`.

## 10. License

All files: `MIT`. Mention in `README.md` only.
