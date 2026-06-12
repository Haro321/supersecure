# supersecure

A Claude Code skill for **website security**: source-code review, live URL probing, threat modeling, and incident triage for websites, web apps, and HTTP APIs.

Modeled structurally on [`pbakaus/impeccable`](https://github.com/pbakaus/impeccable) — same skill-with-reference-docs shape, security focus instead of design.

## Install

```bash
git clone <this-repo> supersecure
cd supersecure
bash install.sh
```

The script symlinks `skill/` into `~/.claude/skills/supersecure/`. It's idempotent (re-running is safe), refuses to clobber a real directory, and replaces stale symlinks.

Verify:

```bash
ls -la ~/.claude/skills/supersecure
# lrwxrwxrwx ... supersecure -> /path/to/repo/skill
```

Then in any Claude Code session:

```
/supersecure
```

…shows the context-aware command menu.

## What it covers

**Workflows:**

- **Source-code security review** — audit existing source for vulns (auth flows, input handling, secrets, headers, dep vulns).
- **Live URL probing** — passive recon (HEAD/GET/OPTIONS only) for headers, CSP, CORS, cookies, TLS, info disclosure. Authorization gate is non-negotiable: the target origin must be listed in `.supersecure/authorized-targets.txt` (mtime within 30 days) before any HTTP request goes out.
- **Threat modeling** — STRIDE walkthrough, trust boundaries, data flow diagrams. Before-code design review.
- **Incident triage** — reported vuln → severity → blast radius → containment plan. Forensics hints included.

**Topics:** XSS, CSRF, SQL/NoSQL/command/template/LDAP injection, SSRF, open redirect, file upload, insecure deserialization, prototype pollution, JWT/OAuth, broken auth, IDOR, MFA, CORS reflection, CSP gaps, missing security headers, weak hashing, hand-rolled crypto, secret exposure, dep vulns, supply-chain (SRI, typosquats), rate-limit gaps, log-leak of secrets, privacy/PII handling, debug-mode shipped to prod, plus a catalog of dangerous patterns LLMs habitually emit (`reference/codex.md`).

## Supported stacks

Reference docs include canonical fix snippets for:

- **JavaScript / TypeScript:** Express, Next.js, Nest.js
- **Python:** Django, Flask, FastAPI
- **Ruby:** Rails
- **PHP:** Laravel
- **Java:** Spring
- **Go:** Gin, Echo
- **.NET:** ASP.NET Core
- **Edge / static hosting:** Cloudflare Pages, Vercel, Netlify
- **Static sites:** vanilla `_headers` / `vercel.json` / `netlify.toml`

## Command vocabulary

The full table lives in [`skill/SKILL.md`](skill/SKILL.md). Summary:

| Category | Commands |
|---|---|
| **Entry / workflow** | `init`, `audit`, `review`, `harden`, `triage`, `threat-model`, `incident`, `probe` |
| **Network** | `headers`, `csp`, `cors`, `cookies`, `tls` |
| **Auth** | `auth`, `jwt`, `oauth` |
| **Vulnerabilities** | `xss`, `csrf`, `injection`, `ssrf`, `upload` |
| **Hygiene** | `crypto`, `secrets`, `deps`, `supply-chain` |
| **Operations** | `rate-limit`, `logging`, `privacy`, `infra`, `api`, `mobile`, `codex` |
| **Management** | `pin <command>`, `unpin <command>` |

## How this differs from `/security-review`

Claude Code ships with a built-in `/security-review` skill that reviews the current git diff. `supersecure` is bigger:

- **`security-review`** runs against your current branch diff, surfaces inline findings, and ends. Great for "did this PR introduce something bad?"
- **`supersecure`** is a full taxonomy + workflow toolkit: scored project audits, live URL probing (file-gated), threat modeling, incident response. Great for "where does this project stand on security" and "we just got a bug report, what now?"

Use both — they overlap by design, not by accident. `security-review` for fast PR-level coverage; `supersecure audit` for the periodic full-posture pass and the workflow-shaped tasks (triage, threat-model, incident).

## Authorization gate (load-bearing safety)

The `probe` command will refuse to probe any URL unless:

1. `.supersecure/authorized-targets.txt` exists in your project's cwd.
2. The file lists the exact origin (scheme + host + non-default port) you're probing.
3. The file's mtime is within the last 30 days.

This is enforced by `skill/scripts/probe-auth.mjs` and embedded in `skill/SKILL.md`'s setup gates. It's the single mechanism that prevents the skill from being a thin wrapper around `curl` for unauthorized recon.

For active scanning / payload-bearing testing (against systems you own AND with explicit authorization), use Burp Suite, OWASP ZAP, or Nuclei — those tools are built for the workflow and produce the audit trail an engagement needs.

## File layout

```
supersecure/
├── README.md                 ← you are here
├── SECURITY.md               ← canonical taxonomy + severity ladder + audit rubric + ban list
├── SECURITY.bans.json        ← machine-readable mirror of the ban list (ban-check.mjs consumes this)
├── install.sh                ← symlink installer
├── .supersecure/             ← example .supersecure/ scaffold (gitignored runtime state)
└── skill/
    ├── SKILL.md              ← entry point loaded by Claude Code
    ├── reference/*.md        ← topic-by-topic reference docs (~33 of them)
    ├── scripts/*.mjs         ← Node ESM helpers (probe-auth, ban-check, secret-scan, ...)
    ├── scripts/command-metadata.json ← routing data; lists every verb
    └── agents/*.md           ← sub-agent prompts (code-audit, threat-model, triage)
```

## Posture (the principles the skill embeds)

- **Assume breach.** Plan defenses for after the attacker is inside.
- **Defense in depth.** No single control is enough.
- **Least privilege.** Default deny.
- **Fail closed.** On error, deny access.
- **Trust no input.** Validate at every boundary.
- **Never roll your own crypto.** Use battle-tested libraries.
- **Log everything; never log secrets.**
- **Be severity-honest.** Use the rubric in `SECURITY.md`.
- **Ethical bounds.** Never help with offensive ops on systems the user doesn't own. The authorization gate is non-negotiable.

## Out of scope (v0.1)

- Active exploitation, fuzzing, payload-bearing pentesting. (Burp / ZAP / Nuclei.)
- Automated remediation patching — `supersecure` recommends fixes; it edits code only on explicit instruction.
- Compliance certification — citing GDPR / PCI / HIPAA / SOC2, never certifying.
- Cloud IaC deep dives (Terraform / CloudFormation full audit).
- Mobile binary reverse engineering.
- Cryptographic protocol design review for new protocols (escalate to specialist).

## License

MIT.
