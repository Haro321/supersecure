# `supersecure` — Spec

## Goal

Build a Claude Code skill modeled on **[pbakaus/impeccable](https://github.com/pbakaus/impeccable)** but focused on **website security** instead of design. The skill lives in this repo and is installed into `~/.claude/skills/supersecure/` via a symlink so it's immediately usable in any Claude Code session.

## Scope (in)

The skill covers **all four** of the following workflows for websites, web apps, and HTTP APIs:

1. **Source-code security review** — audit existing source for vulns (auth flows, input handling, secrets, headers config, dep vulns).
2. **Live URL probing** — passive/recon-grade probing of a deployed URL: headers, CSP, CORS, cookies, TLS, info disclosure. Strictly HEAD/GET/OPTIONS; never POST/PUT/DELETE; never with payloads.
3. **Threat modeling / design review** — STRIDE walkthrough, data flow diagrams, trust boundaries, before-code design review.
4. **Incident triage** — reported vuln → severity → blast radius → containment plan. Includes log forensics hints.

## Scope (out — v0.1)

- **No active exploitation, fuzzing, or unauthorized pentesting.** Route to Burp / ZAP / Nuclei.
- **No automated remediation patching.** The skill recommends fixes; it does not edit the user's code without explicit instruction.
- **No compliance certification.** We cite GDPR / PCI / HIPAA in `privacy.md` but never claim to certify.
- **No multi-tool build pipeline.** Claude Code only. Skip the impeccable-style `bun run build` that syncs SKILL to Cursor / Aider / Continue.
- **No `update` / `UPDATE_AVAILABLE` mechanism** (v0.2 nice-to-have).
- **No `package.json`.** Scripts are vanilla Node ESM, no npm publish target.
- **No cloud IaC deep dives.** `infra.md` covers container/k8s basics; full Terraform / CloudFormation audit is a separate skill.

## Stacks supported

Documentation must include canonical fix snippets for: **Express**, **Next.js**, **Nest.js**, **Django**, **Flask**, **FastAPI**, **Rails**, **Laravel**, **Spring**, **Go (Gin/Echo)**, **.NET**, **Cloudflare Pages / Vercel / Netlify**, and **static sites**.

## Deliverables

```
supersecure/
├── README.md
├── SECURITY.md                           # operational taxonomy + severity matrix + ban lists
├── install.sh                            # symlinks skill/ → ~/.claude/skills/supersecure/
├── skill/
│   ├── SKILL.md                          # entry point (frontmatter + posture + commands + routing)
│   ├── reference/                        # 33 .md files (see AGENTS.md for the split)
│   ├── scripts/                          # 14 .mjs helpers + command-metadata.json
│   └── agents/                           # 3 sub-agent prompts
└── examples/
    ├── express-hardening.md
    ├── nextjs-csp.md
    ├── fastapi-auth.md
    └── static-site-headers.md
```

## Acceptance criteria

1. **Skill is discoverable** — `~/.claude/skills/supersecure/SKILL.md` exists (via the install.sh symlink) and `head -20` shows valid YAML frontmatter with `name: supersecure` and a paragraph-length description.
2. **Frontmatter parses cleanly** — no YAML errors. Verified by a parse check in qa.
3. **All 33 reference docs exist** and each follows the canonical template: What it is → How it fails → How to detect → How to fix (with stack-specific snippets) → Severity criteria → References.
4. **All 14 helper scripts run** and emit valid JSON to stdout on a smoke test. None mutate the target codebase. None require external network for the source-code-only scripts.
5. **Authorization gating works** — `probe-auth.mjs` returns `{authorized: false}` when `.supersecure/authorized-targets.txt` is missing, stale (>30 days old), or does not contain the target origin. `SKILL.md` setup gate refuses to proceed in that case.
6. **`install.sh` is idempotent** — running it twice is fine; it refuses to overwrite a real directory; it replaces an existing symlink.
7. **End-to-end audit** — invoking the skill on a sample Express app from `examples/` produces a scored report (5 dimensions × 0–4) with concrete findings tagged P0/P1/P2/P3.
8. **All cited ban-list patterns in `SECURITY.md` are actually detected by `ban-check.mjs`** — the ban list and the script must stay in sync.
9. **`command-metadata.json` lists every verb in SKILL.md's command table and points to a real reference file.**
10. **No content is contradicted across docs.** Severity definitions, ban list entries, and rubric dimensions in `SECURITY.md` are the single source of truth — `SKILL.md` and `reference/*.md` cite them, never re-define them.

## Posture (load-bearing principles, embedded into SKILL.md)

- **Assume breach.** Plan defenses for after attacker is inside.
- **Defense in depth.** No single control is enough.
- **Least privilege.** Default deny; grant the minimum.
- **Fail closed.** On error, deny access, not grant it.
- **Trust no input.** Validate at every boundary.
- **Never roll your own crypto.** Use battle-tested libraries.
- **Log everything; never log secrets.** Including in error messages.
- **Be severity-honest.** Don't FUD; don't minimize. Use the rubric.
- **Ethical bounds.** Never help with offensive ops on systems the user doesn't own. The authorization gate is non-negotiable.

## Authorization gating (critical safety mechanism)

`reference/probe.md` and `scripts/probe-auth.mjs` enforce:

1. User must create `.supersecure/authorized-targets.txt` in cwd before any probe runs.
2. File contains one origin per line: `https://example.com` (no paths, no wildcards).
3. File mtime must be within **30 days** — older means re-confirm.
4. `probe-auth.mjs` returns `{authorized: false, reason: "..."}` if any check fails; SKILL.md's setup gate refuses to proceed.
5. `probe.md` only ever runs HEAD / GET / OPTIONS; never POST/PUT/DELETE; never with payloads. Anything deeper routes to Burp/ZAP/Nuclei explicitly.
6. Refusal message must be concrete and quotable: *"I can't probe `<URL>` because `.supersecure/authorized-targets.txt` does not list that origin (or hasn't been refreshed in 30+ days). Create or update that file with the origin you own, then re-run."*
