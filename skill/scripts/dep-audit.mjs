#!/usr/bin/env node
// Usage: dep-audit.mjs [dir]
// Wraps npm audit / yarn audit / pnpm audit / pip-audit / bundle audit.
// Output: {dir, tool, available: bool, findings: [...], rawSummary?, error?}

import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const dir = resolve(process.argv[2] || '.');

function hasCmd(cmd) {
  const r = spawnSync('command', ['-v', cmd], { shell: '/bin/sh' });
  if (r.status === 0 && r.stdout.toString().trim()) return true;
  const r2 = spawnSync('which', [cmd]);
  return r2.status === 0;
}

function runJson(cmd, args, opts = {}) {
  try {
    const out = execFileSync(cmd, args, {
      cwd: dir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 50 * 1024 * 1024,
      ...opts,
    });
    return { ok: true, out };
  } catch (e) {
    // npm audit / yarn audit / etc. exit nonzero when findings are present — but stdout still has JSON.
    return { ok: false, out: e.stdout?.toString?.() || '', err: e.stderr?.toString?.() || e.message };
  }
}

function pickTool() {
  if (existsSync(join(dir, 'package.json'))) {
    if (existsSync(join(dir, 'pnpm-lock.yaml'))) return 'pnpm';
    if (existsSync(join(dir, 'yarn.lock')))     return 'yarn';
    return 'npm';
  }
  if (existsSync(join(dir, 'requirements.txt')) || existsSync(join(dir, 'pyproject.toml')) || existsSync(join(dir, 'Pipfile'))) {
    return 'pip-audit';
  }
  if (existsSync(join(dir, 'Gemfile'))) return 'bundler-audit';
  if (existsSync(join(dir, 'composer.json'))) return 'composer-audit';
  if (existsSync(join(dir, 'go.mod'))) return 'govulncheck';
  if (existsSync(join(dir, 'Cargo.toml'))) return 'cargo-audit';
  return null;
}

const tool = pickTool();

if (!tool) {
  process.stdout.write(JSON.stringify({
    dir, tool: null, available: false, findings: [],
    error: 'no recognizable manifest in this directory (package.json, requirements.txt, Gemfile, composer.json, go.mod, Cargo.toml)',
  }, null, 2) + '\n');
  process.exit(0);
}

function normalizeNpmAudit(json) {
  const findings = [];
  if (json.vulnerabilities) {
    for (const [name, v] of Object.entries(json.vulnerabilities)) {
      findings.push({
        package: name,
        severity: v.severity || null,
        range: v.range || null,
        title: v.via && v.via.find && (v.via.find(x => typeof x === 'object' && x.title) || {}).title || null,
        cves: v.via && v.via.filter ? v.via.filter(x => typeof x === 'object' && x.url).map(x => x.url) : [],
        fix: v.fixAvailable || null,
      });
    }
  } else if (Array.isArray(json.advisories)) {
    for (const a of json.advisories) {
      findings.push({
        package: a.module_name, severity: a.severity, range: a.vulnerable_versions,
        title: a.title, cves: a.cves || [], fix: a.patched_versions || null,
      });
    }
  } else if (json.advisories && typeof json.advisories === 'object') {
    for (const a of Object.values(json.advisories)) {
      findings.push({
        package: a.module_name, severity: a.severity, range: a.vulnerable_versions,
        title: a.title, cves: a.cves || [], fix: a.patched_versions || null,
      });
    }
  }
  return findings;
}

let result = { dir, tool, available: false, findings: [], rawSummary: null };

function tryParse(s) { try { return JSON.parse(s); } catch { return null; } }

if (tool === 'npm') {
  if (!hasCmd('npm')) { result.error = 'npm not installed'; }
  else {
    result.available = true;
    const r = runJson('npm', ['audit', '--json']);
    const json = tryParse(r.out);
    if (json) {
      result.findings = normalizeNpmAudit(json);
      result.rawSummary = json.metadata?.vulnerabilities || null;
    } else { result.error = r.err || 'failed to parse npm audit output'; }
  }
} else if (tool === 'yarn') {
  if (!hasCmd('yarn')) { result.error = 'yarn not installed'; }
  else {
    result.available = true;
    // Try classic yarn audit first
    const r = runJson('yarn', ['audit', '--json']);
    // yarn audit emits newline-delimited JSON
    const lines = r.out.split('\n').filter(Boolean);
    for (const ln of lines) {
      const j = tryParse(ln);
      if (j && j.type === 'auditAdvisory' && j.data && j.data.advisory) {
        const a = j.data.advisory;
        result.findings.push({
          package: a.module_name, severity: a.severity, range: a.vulnerable_versions,
          title: a.title, cves: a.cves || [], fix: a.patched_versions || null,
        });
      } else if (j && j.type === 'auditSummary') {
        result.rawSummary = j.data;
      }
    }
  }
} else if (tool === 'pnpm') {
  if (!hasCmd('pnpm')) { result.error = 'pnpm not installed'; }
  else {
    result.available = true;
    const r = runJson('pnpm', ['audit', '--json']);
    const json = tryParse(r.out);
    if (json) {
      result.findings = normalizeNpmAudit(json);
      result.rawSummary = json.metadata?.vulnerabilities || null;
    } else { result.error = r.err || 'failed to parse pnpm audit output'; }
  }
} else if (tool === 'pip-audit') {
  if (!hasCmd('pip-audit')) { result.error = 'pip-audit not installed (pip install pip-audit)'; }
  else {
    result.available = true;
    const r = runJson('pip-audit', ['--format', 'json']);
    const json = tryParse(r.out);
    if (json && Array.isArray(json.dependencies)) {
      for (const d of json.dependencies) {
        for (const v of (d.vulns || [])) {
          result.findings.push({
            package: d.name, version: d.version, id: v.id, fix: (v.fix_versions || []).join(','),
            severity: v.severity || null, description: v.description || null,
          });
        }
      }
    } else if (json && Array.isArray(json)) {
      // older format
      for (const f of json) {
        result.findings.push({
          package: f.name, version: f.version, id: f.id,
          fix: (f.fix_versions || []).join(','), description: f.description || null,
        });
      }
    } else if (r.err) {
      result.error = r.err.slice(0, 1000);
    }
  }
} else if (tool === 'bundler-audit') {
  if (!hasCmd('bundle')) { result.error = 'bundler not installed'; }
  else if (!hasCmd('bundler-audit') && !runJson('bundle', ['audit', '--help']).ok) {
    result.error = 'bundler-audit not installed (gem install bundler-audit)';
  } else {
    result.available = true;
    const r = runJson('bundle', ['audit', '--format', 'json']);
    const json = tryParse(r.out);
    if (json && Array.isArray(json.results)) {
      for (const f of json.results) {
        result.findings.push({
          package: f.gem || f.name, version: f.version,
          advisory: f.advisory?.id, severity: f.advisory?.criticality || null,
          title: f.advisory?.title, url: f.advisory?.url,
        });
      }
    } else if (r.err) {
      result.error = r.err.slice(0, 1000);
    }
  }
} else if (tool === 'composer-audit') {
  if (!hasCmd('composer')) { result.error = 'composer not installed'; }
  else {
    result.available = true;
    const r = runJson('composer', ['audit', '--format', 'json']);
    const json = tryParse(r.out);
    if (json && json.advisories) {
      for (const [pkg, advs] of Object.entries(json.advisories)) {
        for (const a of advs) {
          result.findings.push({
            package: pkg, advisory: a.advisoryId, title: a.title, link: a.link,
            severity: a.severity || null, cve: a.cve, affected: a.affectedVersions,
          });
        }
      }
    } else if (r.err) {
      result.error = r.err.slice(0, 1000);
    }
  }
} else if (tool === 'govulncheck') {
  if (!hasCmd('govulncheck')) { result.error = 'govulncheck not installed (go install golang.org/x/vuln/cmd/govulncheck@latest)'; }
  else {
    result.available = true;
    const r = runJson('govulncheck', ['-json', './...']);
    // govulncheck emits NDJSON
    for (const ln of r.out.split('\n').filter(Boolean)) {
      const j = tryParse(ln);
      if (j && j.osv) {
        result.findings.push({
          id: j.osv.id, summary: j.osv.summary, severity: j.osv.severity || null,
          aliases: j.osv.aliases || [],
        });
      }
    }
  }
} else if (tool === 'cargo-audit') {
  if (!hasCmd('cargo-audit')) { result.error = 'cargo-audit not installed (cargo install cargo-audit)'; }
  else {
    result.available = true;
    const r = runJson('cargo', ['audit', '--json']);
    const json = tryParse(r.out);
    if (json && json.vulnerabilities && Array.isArray(json.vulnerabilities.list)) {
      for (const v of json.vulnerabilities.list) {
        result.findings.push({
          package: v.package?.name, version: v.package?.version,
          id: v.advisory?.id, title: v.advisory?.title,
          severity: v.advisory?.severity, url: v.advisory?.url,
        });
      }
    }
  }
}

process.stdout.write(JSON.stringify(result, null, 2) + '\n');
