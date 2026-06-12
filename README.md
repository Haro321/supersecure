# supersecure

A Claude Code skill for **website security** — audit, harden, threat-model, probe, and fix.

## Install

**macOS / Linux:**
```bash
git clone https://github.com/Haro321/supersecure.git
cd supersecure && bash install.sh
```

**Windows (WSL):** same as above, run it inside your WSL shell.

**Windows (native PowerShell, as Administrator):**
```powershell
git clone https://github.com/Haro321/supersecure.git
cd supersecure
New-Item -ItemType SymbolicLink -Path "$env:USERPROFILE\.claude\skills\supersecure" -Target "$PWD\skill"
```

Verify with `ls ~/.claude/skills/supersecure`. Requires [Claude Code](https://docs.claude.com/en/docs/claude-code/overview), git, and Node 20+.

## Use

In any project, open Claude Code and run:

```
/supersecure init       # scan everything, write .supersecure/findings.jsonl
/supersecure audit      # 5-dim scored audit, findings tagged P0–P3
/supersecure fix        # iterative group-by-group fix, rescans until clean
```

That's the loop. `init` once per project, `audit` for the score, `fix` to clean up.

## All commands

| Category | Commands |
|---|---|
| **Workflow** | `init`, `audit`, `review`, `harden`, `fix`, `triage`, `threat-model`, `incident`, `probe` |
| **Network** | `headers`, `csp`, `cors`, `cookies`, `tls` |
| **Auth** | `auth`, `jwt`, `oauth` |
| **Vulnerabilities** | `xss`, `csrf`, `injection`, `ssrf`, `upload` |
| **Hygiene** | `crypto`, `secrets`, `deps`, `supply-chain` |
| **Operations** | `rate-limit`, `logging`, `privacy`, `infra`, `api`, `mobile`, `codex`, `vibe` |
| **Management** | `pin <command>`, `unpin <command>` |

Type `/supersecure` with no arguments for the context-aware menu.

## License

MIT.
