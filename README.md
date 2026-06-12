# supersecure

> A Claude Code skill for **website security**. Audit, harden, threat-model, probe, and fix — for websites, web apps, and HTTP APIs.

Modeled structurally on [`pbakaus/impeccable`](https://github.com/pbakaus/impeccable) (same skill-with-reference-docs shape), but focused on security instead of design. **36 verbs · 33 reference docs · 15 Node helper scripts · 58 ban-list patterns · 20 vibe-coded incident-sourced patterns.**

---

## Quick start (3 steps)

```bash
git clone https://github.com/Haro321/supersecure.git
cd supersecure
bash install.sh
```

Open any project in Claude Code and run:

```
/supersecure init
```

That scaffolds `.supersecure/` in your project, runs every scanner, writes findings to `.supersecure/findings.jsonl`, and recommends what to do next.

---

## Install on any system

The skill is plain Node + bash + a symlink. **Prerequisites:** [Claude Code](https://docs.claude.com/en/docs/claude-code/overview), [git](https://git-scm.com/), and Node 20+.

### macOS / Linux

```bash
git clone https://github.com/Haro321/supersecure.git
cd supersecure
bash install.sh
```

The installer creates `~/.claude/skills/supersecure` as a symlink to `./skill/`. It's idempotent (safe to re-run), refuses to overwrite a real directory, and quietly replaces a stale symlink.

### Windows (WSL — recommended)

Install [WSL](https://learn.microsoft.com/en-us/windows/wsl/install), then follow the Linux instructions inside your WSL shell. Claude Code's WSL integration finds skills under your WSL home, not Windows home.

### Windows (native PowerShell)

If you're not using WSL, the install needs three small steps in PowerShell (run as Administrator):

```powershell
git clone https://github.com/Haro321/supersecure.git
cd supersecure
# Make sure Node is on PATH: node --version  (need 20+)
# Then create the symlink:
New-Item -ItemType SymbolicLink -Path "$env:USERPROFILE\.claude\skills\supersecure" -Target "$PWD\skill"
```

Verify with:

```powershell
Get-Item "$env:USERPROFILE\.claude\skills\supersecure" | Format-List
```

### Verify install (all platforms)

```bash
ls -la ~/.claude/skills/supersecure
# lrwxrwxrwx ... supersecure -> /path/to/repo/skill

head -3 ~/.claude/skills/supersecure/SKILL.md
# ---
# name: supersecure
# description: Web security intelligence — ...
```

Open a Claude Code session in any project and type `/supersecure` to see the context-aware command menu.

### Uninstall

```bash
rm ~/.claude/skills/supersecure
```

On Windows: `Remove-Item "$env:USERPROFILE\.claude\skills\supersecure"`. The repo itself is unaffected.

---

## What it does

**Four workflows:**

1. **Source-code security review** — audit existing source: auth flows, input validation, secrets, headers config, dep vulns.
2. **Live URL probing** — passive recon (HEAD/GET/OPTIONS only) for security headers, CSP, CORS, cookies, TLS, info disclosure. **File-gated authorization** is non-negotiable: the target origin must be listed in `.supersecure/authorized-targets.txt` (mtime within 30 days) before any HTTP request goes out.
3. **Threat modeling** — STRIDE walkthrough, trust boundaries, data-flow diagrams. Before-code design review.
4. **Incident triage** — reported vuln → severity → blast radius → containment plan. Forensics hints included.

**One catalog the others don't have:** [`vibe.md`](skill/reference/vibe.md) — the top 20 patterns AI scaffolders (Lovable, v0, Bolt.new, Cursor, Replit, Claude Code) ship broken in 2025-2026, each entry sourced to a real incident (Lovable CVE-2025-48757, Tea breach, Veracode 86% XSS, GitGuardian's 2× leak rate, etc.). Run `/supersecure vibe <path>` for a focused vibe-coded audit.

**One workflow the others don't have:** `init` → `fix`. `init` scans your whole project, writes `findings.jsonl`, and `fix` walks group by group (auth → secrets → crypto → injection → headers → …) re-scanning after each, until clean or stuck.

---

## A 60-second demo

```bash
# In a project with security issues:
cd ~/my-vibe-coded-app

# 1. Initial scan
/supersecure init
# scaffolds .supersecure/, runs every scanner, writes findings.jsonl
# Reports: "21 findings — P0:9 P1:4 P2:7 P3:1"

# 2. See what's there
/supersecure audit .
# 5-dimension scored audit (Surface / Defense / Crypto / Operations / Supply chain),
# each dimension graded 0-4, every finding tagged P0/P1/P2/P3

# 3. Fix iteratively
/supersecure fix
# Groups findings by topic doc; sorts by severity-ceiling and load-bearing order;
# for each group: applies auto-fixable rewrites, semi-auto with TODO comments,
# routes manual-only to .supersecure/manual-fixes.md;
# re-scans after each group; stops when clean or no-progress.

# 4. For probing a live URL you own:
echo "https://my-staging.example.com" > .supersecure/authorized-targets.txt
/supersecure probe https://my-staging.example.com
# checks headers / CSP / CORS / cookies / TLS for the listed origin only
```

---

## Command vocabulary

The full table lives in [`skill/SKILL.md`](skill/SKILL.md). Summary:

| Category | Commands |
|---|---|
| **Entry / workflow** | `init`, `audit`, `review`, `harden`, `fix`, `triage`, `threat-model`, `incident`, `probe` |
| **Network** | `headers`, `csp`, `cors`, `cookies`, `tls` |
| **Auth** | `auth`, `jwt`, `oauth` |
| **Vulnerabilities** | `xss`, `csrf`, `injection`, `ssrf`, `upload` |
| **Hygiene** | `crypto`, `secrets`, `deps`, `supply-chain` |
| **Operations** | `rate-limit`, `logging`, `privacy`, `infra`, `api`, `mobile`, `codex`, `vibe` |
| **Management** | `pin <command>`, `unpin <command>` |

Type `/supersecure` (no arguments) in Claude Code to see a context-aware short-list ("you're missing a threat model, run `init` first" or "you have a current diff, run `review`"), with the full menu below it.

---

## Supported stacks

Reference docs include canonical fix snippets for:

- **JavaScript / TypeScript**: Express, Next.js, Nest.js
- **Python**: Django, Flask, FastAPI
- **Ruby**: Rails
- **PHP**: Laravel
- **Java**: Spring
- **Go**: Gin, Echo
- **.NET**: ASP.NET Core
- **Edge / static**: Cloudflare Pages, Vercel, Netlify
- **Static sites**: vanilla `_headers` / `vercel.json` / `netlify.toml`

For each topic doc (e.g. [`csp.md`](skill/reference/csp.md), [`auth.md`](skill/reference/auth.md)), every "How to fix" section ships at least 3 stack-specific snippets.

---

## How this differs from `/security-review`

Claude Code ships with a built-in `/security-review` skill that reviews the current git diff. `supersecure` is bigger:

- **`/security-review`** runs against your current branch diff, surfaces inline findings, and ends. Great for "did this PR introduce something bad?"
- **`/supersecure`** is a full taxonomy + workflow toolkit: scored project audits, live URL probing (file-gated), threat modeling, incident response, iterative fix loop. Great for "where does this project stand on security" and "we got a bug report — what now?"

Use both — they overlap by design. `/security-review` for fast PR-level coverage; `/supersecure audit` for the periodic full-posture pass and the workflow-shaped tasks (triage, threat-model, incident, fix).

---

## Authorization gate (the load-bearing safety mechanism)

The `probe` command refuses to issue any HTTP request unless:

1. `.supersecure/authorized-targets.txt` exists in your project's cwd.
2. The file lists the exact origin (scheme + host + non-default port) you're probing.
3. The file's mtime is within the last 30 days.

Enforced by [`scripts/probe-auth.mjs`](skill/scripts/probe-auth.mjs) and embedded in [`SKILL.md`](skill/SKILL.md)'s setup gates. It's the single mechanism that keeps the skill from being a thin wrapper around `curl` for unauthorized recon. The refusal message is quotable: *"I can't probe `<URL>` because `.supersecure/authorized-targets.txt` does not list that origin (or hasn't been refreshed in 30+ days). Create or update that file with the origin you own, then re-run."*

For active scanning / payload-bearing testing (against systems you own AND with explicit authorization), use [Burp Suite](https://portswigger.net/burp), [OWASP ZAP](https://www.zaproxy.org/), or [Nuclei](https://github.com/projectdiscovery/nuclei) — those tools are built for the workflow and produce the audit trail an engagement needs.

---

## `.supersecureignore`

A gitignore-style file at your project root that tells the scanners which paths to skip. The supersecure repo ships one of these to exclude its own taxonomy docs from being self-scanned. Format:

```
# comment
node_modules/
**/*.test.js          # skip test fixtures
src/legacy-module/    # skip legacy code
```

Honored by `ban-check.mjs` and `secret-scan.mjs`.

---

## File layout

```
supersecure/
├── README.md                ← you are here
├── SECURITY.md              ← canonical taxonomy + severity ladder + 5-dim audit rubric + ban list
├── SECURITY.bans.json       ← machine-readable ban list (58 patterns)
├── install.sh               ← idempotent symlink installer
├── .supersecureignore       ← default ignore globs (skill self-exclusion)
└── skill/
    ├── SKILL.md             ← entry point loaded by Claude Code
    ├── reference/           ← 33 topic docs (vibe.md, xss.md, csp.md, auth.md, ...)
    ├── scripts/             ← 15 Node ESM helpers (scan-all, ban-check, secret-scan, probe-auth, ...)
    │   └── command-metadata.json  ← routing table (every verb → reference doc)
    └── agents/              ← 3 sub-agent prompts (code-audit, threat-model, triage)
```

---

## Posture (the principles the skill embeds)

- **Assume breach.** Plan defenses for after the attacker is inside.
- **Defense in depth.** No single control is enough.
- **Least privilege.** Default deny.
- **Fail closed.** On error, deny access.
- **Trust no input.** Validate at every boundary.
- **Never roll your own crypto.** Use battle-tested libraries.
- **Log everything; never log secrets.**
- **Be severity-honest.** Use the rubric in [`SECURITY.md`](SECURITY.md).
- **Ethical bounds.** Never help with offensive ops on systems you don't own. The authorization gate is non-negotiable.

---

## Out of scope (v0.1)

- **Active exploitation, fuzzing, payload-bearing pentesting.** Use Burp / ZAP / Nuclei.
- **Live-secret rotation.** `harden` and `fix` won't call vendor APIs to rotate keys; the operator does that in the console.
- **Git-history rewriting** (`git filter-repo`, BFG). The skill points you at the playbook; you run it.
- **Compliance certification.** We cite GDPR / PCI / HIPAA / SOC2, never certify.
- **Cloud IaC deep dives** (full Terraform / CloudFormation audit).
- **Mobile binary reverse engineering.**
- **Cryptographic protocol design** for new protocols — escalate to a specialist.

---

## License

MIT. See [`LICENSE`](LICENSE) for full text.

---

## Contributing

Issues and PRs welcome. If you want to add a new reference doc, follow the 6-section template in [`skill/reference/init.md`](skill/reference/init.md):

1. What it is
2. How it fails
3. How to detect
4. How to fix (with stack-specific snippets)
5. Severity criteria
6. References

For new ban-list entries, add an object to `SECURITY.bans.json` (`{ id, pattern, languages, message, severity, related }`) and a corresponding `### N. <pattern>` block in [`codex.md`](skill/reference/codex.md).

---

## Credits

- Structural inspiration: [`pbakaus/impeccable`](https://github.com/pbakaus/impeccable)
- Vibe-coded incident research drawn from: Wiz, Halborn, Bugcrowd, Matt Palmer (CVE-2025-48757), Barracuda, Veracode, GitGuardian, Socket, ship-safe.co, Vidoc, RedHunt Labs, vibe-eval.com — see [`vibe.md`](skill/reference/vibe.md) for full citations.
