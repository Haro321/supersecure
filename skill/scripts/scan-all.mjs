#!/usr/bin/env node
// Usage: scan-all.mjs [target-dir] [--out <path>] [--bans <path>] [--no-deps]
//
// Orchestrates every read-only scanner in skill/scripts/ and writes a unified
// JSONL stream of findings to stdout (one JSON object per line). With --out,
// also writes the same stream to <path> (typically .supersecure/findings.jsonl).
//
// Each line has the schema:
//   { ts, source, id, file, line?, severity, message, snippet?, related? }
//
// Sources run: ban-check, secret-scan, taint-grep, redirect-check, sri-check,
// dep-audit (skip with --no-deps if you don't want the network/manifest deps step).
//
// Exit 0 on success (regardless of finding count). Exit 1 only on orchestrator
// error (e.g., bans file missing). Per-scanner failures are reported as a
// finding with source:"scan-all" and severity:"P3" rather than aborting.

import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

const args = process.argv.slice(2);
let target = null;
let outPath = null;
let bansOverride = null;
let runDeps = true;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--out') outPath = args[++i];
  else if (a === '--bans') bansOverride = args[++i];
  else if (a === '--no-deps') runDeps = false;
  else if (!target) target = a;
}
const root = resolve(target || '.');
const ts = new Date().toISOString();
const findings = [];

function runScanner(name, scriptArgs) {
  const script = join(here, `${name}.mjs`);
  if (!existsSync(script)) {
    findings.push({ ts, source: 'scan-all', id: 'scanner-missing', file: script, severity: 'P3',
      message: `Scanner ${name} not found at ${script}.` });
    return [];
  }
  try {
    const out = execFileSync('node', [script, ...scriptArgs], {
      cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024,
    });
    const trimmed = out.trim();
    if (!trimmed) return [];
    return JSON.parse(trimmed);
  } catch (e) {
    findings.push({ ts, source: 'scan-all', id: `${name}-error`, file: root, severity: 'P3',
      message: `${name} failed: ${e.message || e}`.slice(0, 500) });
    return [];
  }
}

// 1. ban-check
{
  const sub = bansOverride ? [root, '--bans', bansOverride] : [root];
  const out = runScanner('ban-check', sub);
  if (Array.isArray(out)) {
    for (const r of out) {
      if (r && r.id) {
        findings.push({ ts, source: 'ban-check', id: r.id, file: r.file, line: r.line,
          severity: r.severity || 'P2', message: r.message || '', snippet: r.snippet || '',
          related: r.related || null });
      }
    }
  } else if (out && out.error) {
    findings.push({ ts, source: 'scan-all', id: 'ban-check-error', file: root, severity: 'P3',
      message: out.detail || out.error });
  }
}

// 2. secret-scan
{
  const out = runScanner('secret-scan', [root]);
  if (Array.isArray(out)) {
    for (const r of out) {
      if (r && r.type) {
        findings.push({ ts, source: 'secret-scan', id: r.type, file: r.file, line: r.line,
          severity: r.severity || 'P1',
          message: `Secret-pattern (${r.type}) detected. If real, rotate it immediately and remove from git history.`,
          snippet: r.snippet || '', related: 'reference/secrets.md' });
      }
    }
  }
}

// 3. taint-grep
{
  const out = runScanner('taint-grep', [root]);
  if (Array.isArray(out)) {
    for (const r of out) {
      if (r) {
        findings.push({ ts, source: 'taint-grep', id: 'taint-flow',
          file: r.file || r.sinkFile, line: r.sinkLine || r.line, severity: r.severity || 'P2',
          message: `Source-to-sink: ${r.source || 'user-input'} → ${r.sink || 'dangerous call'}.`,
          snippet: r.snippet || '', related: 'reference/injection.md' });
      }
    }
  }
}

// 4. redirect-check
{
  const out = runScanner('redirect-check', [root]);
  if (Array.isArray(out)) {
    for (const r of out) {
      if (r) {
        findings.push({ ts, source: 'redirect-check', id: 'open-redirect',
          file: r.file, line: r.line, severity: r.severity || 'P2',
          message: r.message || 'Open-redirect taint: user-supplied value flows to a redirect sink.',
          snippet: r.snippet || '', related: 'reference/ssrf.md' });
      }
    }
  }
}

// 5. sri-check
{
  const out = runScanner('sri-check', [root]);
  if (Array.isArray(out)) {
    for (const r of out) {
      if (r && r.has_integrity === false) {
        findings.push({ ts, source: 'sri-check', id: 'missing-sri',
          file: r.file || r.path || null, line: r.line || 1, severity: 'P3',
          message: `External ${r.tag || 'script/link'} (${r.src || 'unknown'}) missing 'integrity' attribute.`,
          snippet: (r.snippet || r.src || '').slice(0, 200), related: 'reference/supply-chain.md' });
      }
    }
  }
}

// 6. dep-audit (optional)
if (runDeps) {
  const out = runScanner('dep-audit', [root]);
  if (Array.isArray(out)) {
    for (const r of out) {
      if (r) {
        findings.push({ ts, source: 'dep-audit', id: r.id || r.advisory || 'dep-vuln',
          file: r.file || 'manifest', line: r.line || null,
          severity: r.severity || 'P2',
          message: r.message || `Vulnerable dependency: ${r.name || ''} ${r.range || ''}`.trim(),
          snippet: r.snippet || '', related: 'reference/deps.md' });
      }
    }
  } else if (out && out.findings && Array.isArray(out.findings)) {
    for (const r of out.findings) {
      findings.push({ ts, source: 'dep-audit', id: r.id || r.advisory || 'dep-vuln',
        file: r.file || 'manifest', line: r.line || null,
        severity: r.severity || 'P2',
        message: r.message || `Vulnerable dependency: ${r.name || ''} ${r.range || ''}`.trim(),
        snippet: r.snippet || '', related: 'reference/deps.md' });
    }
  }
}

// Emit JSONL to stdout. Optionally also write to --out path.
const lines = findings.map(f => JSON.stringify(f)).join('\n');
process.stdout.write(lines + (lines ? '\n' : ''));

// Summary on stderr.
const counts = { P0: 0, P1: 0, P2: 0, P3: 0, other: 0 };
for (const f of findings) (counts[f.severity] = (counts[f.severity] || 0) + 1);
process.stderr.write(`scan-all: ${findings.length} findings — P0:${counts.P0} P1:${counts.P1} P2:${counts.P2} P3:${counts.P3}\n`);

if (outPath) {
  const out = resolve(outPath);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, lines + (lines ? '\n' : ''));
  process.stderr.write(`scan-all: wrote ${findings.length} findings to ${out}\n`);
}
