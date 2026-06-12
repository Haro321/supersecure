# Dependencies

## What it is

Every project ships its dependencies' bugs alongside its own. A modern web app has 200–2000 transitive deps, and "audit" really means: which of those have known CVEs, which are no longer maintained, which look fine today but might exfiltrate keys tomorrow (see `reference/supply-chain.md` for that angle). This doc covers the **known-vuln** half: running per-ecosystem vulnerability auditors, triaging findings, pinning ranges, and shipping a patch loop.

## How it fails

- **Pinned to a version with a known RCE**: `lodash@4.17.10` (prototype pollution) shipping in prod because the lockfile was never refreshed.
- **Unpinned range silently picks a malicious patch release**: `"event-stream": "^3.3.4"` famously fetched `3.3.6` which had a backdoor stealing crypto wallets.
- **Transitive dep is the vulnerable one**, hidden behind a direct dep that itself looks fine. `npm audit` reports it; running `npm ls <cve-pkg>` shows the chain.
- **Audit ignored because "we'll fix it later"**: a year later it's still there and someone files a bug bounty report.
- **GitHub Dependabot alerts disabled** or piped to `noreply@`; nobody sees them.
- **Lockfile out of sync with `package.json`**: CI builds match `package.json` ranges, prod was built from a stale lockfile. Two different dep trees in two environments.
- **Pre-release / `next` / `canary` dependency** shipped to prod by accident.

## How to detect

- **Static (source review)**:
  - Run `node skill/scripts/dep-audit.mjs <dir>` — auto-detects the ecosystem and wraps `npm audit --json`, `pnpm audit --json`, `yarn npm audit --json`, `pip-audit --format json`, `bundle audit --format json`, `composer audit --format json`. Pass-through findings.
  - Cross-check the lockfile is committed: `ls package-lock.json yarn.lock pnpm-lock.yaml requirements.txt Gemfile.lock composer.lock`.
  - Look for `^` / `~` ranges on critical paths (auth, crypto, web framework) — pinned exact versions add reproducibility but trade off security-patch lag. Pick a stance and document it.
- **Live (probe)**: N/A — dep audit is static-only.

## How to fix

Canonical pattern:

1. **Lockfile is committed**; CI installs with `npm ci` / `yarn install --frozen-lockfile` / `pnpm install --frozen-lockfile` / `pip install -r requirements.txt --require-hashes`, never a fresh resolution.
2. **Auditor runs in CI** on every PR; fails the build on **high** or **critical** severity unless an explicit suppression with expiry is in `.audit-ignore`.
3. **Renovate or Dependabot** open PRs continuously; team merges them on a weekly cadence.
4. **Hashes pinned** where possible (`--require-hashes` in pip, integrity hashes in `npm`/`pnpm` lockfiles, both already on by default).
5. **Pre-install hooks disabled** for production installs (`npm ci --ignore-scripts`).

### Stack snippets

**Express / Next.js / any Node**:
```bash
# package.json: "scripts": { "audit": "npm audit --audit-level=high" }
npm ci --omit=dev --ignore-scripts
npm audit --audit-level=high      # exits non-zero on high/critical
# CI step:
- run: node skill/scripts/dep-audit.mjs .
```
For Yarn / pnpm: `yarn npm audit`, `pnpm audit --audit-level high`.

**Django / Flask / FastAPI**:
```bash
pip install pip-audit
pip-audit --format json > audit.json   # exits non-zero on findings
# Or with hash pinning:
pip-compile --generate-hashes requirements.in
pip install -r requirements.txt --require-hashes
```

**Rails**:
```bash
gem install bundler-audit
bundle audit check --update   # refreshes the advisory DB then fails on findings
```

**Spring (Maven)**:
```xml
<plugin>
  <groupId>org.owasp</groupId>
  <artifactId>dependency-check-maven</artifactId>
  <version>9.x.x</version>
  <executions><execution><goals><goal>check</goal></goals></execution></executions>
  <configuration><failBuildOnCVSS>7</failBuildOnCVSS></configuration>
</plugin>
```
Gradle: `org.owasp.dependencycheck` plugin, same `failBuildOnCVSS`.

**Go**:
```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```

**.NET**:
```bash
dotnet list package --vulnerable --include-transitive
```

**Static sites**: typically only build-time deps; the same Node audit applies. Runtime CDN deps belong in `reference/supply-chain.md`.

### `dep-audit.mjs` helper schema

```
node skill/scripts/dep-audit.mjs <dir>
→ stdout: {
    tool: "npm|pnpm|yarn|pip-audit|bundle-audit|composer-audit|govulncheck|dependency-check",
    findings: [
      { name, version, advisory_id, severity: "low|moderate|high|critical",
        cwe: [...], cve: [...], fixed_in: "...", chain: ["root","intermediate","vuln"] }
    ]
  }
```

### Triage rules

- **Critical / High severity, fix available, no behavior change**: merge today.
- **Critical / High, breaking upgrade**: schedule + compensating control (e.g., WAF rule). Track in a known-issue file with an expiry.
- **Moderate**: weekly batch with Dependabot.
- **Low**: monthly batch.
- **Already exploited** (per advisory text): treat as **P0** regardless of CVSS.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- Known-RCE dep on the request path, exploitable as deployed → **P0**.
- Known-RCE dep, not in the request path (build-time only) → **P1** (CI/dev compromise risk).
- Known-AuthBypass dep on the auth path → **P0**.
- High-severity CVE with no public PoC against your usage → **P1**.
- Moderate / low CVE → **P2** / **P3**.
- Unpatched, no advisory yet, but maintainer hasn't shipped in 18 months → **P3** hardening (track; consider migration).

## References

- OWASP: [Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)
- CWE-1104: [Use of Unmaintained Third Party Components](https://cwe.mitre.org/data/definitions/1104.html)
- npm audit: <https://docs.npmjs.com/cli/v10/commands/npm-audit>
- pip-audit: <https://pypi.org/project/pip-audit/>
- GitHub Advisory Database: <https://github.com/advisories>
- OSV: <https://osv.dev>
