#!/usr/bin/env node
// Usage: ban-check.mjs [target-dir] [--bans <path>]
// Compiles patterns from SECURITY.bans.json (sibling at repo root by default) and greps target.
// Output: array of {id, file, line, severity, message, related, snippet}
// Exit 0 on findings; exit 1 only if the bans file is missing/invalid.

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, resolve, relative, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

const args = process.argv.slice(2);
let target = null;
let bansOverride = null;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--bans') bansOverride = args[++i];
  else if (!target) target = args[i];
}
const root = resolve(target || '.');

// Default: ../../SECURITY.bans.json relative to script (skill/scripts/ → repo root).
// Dev fallback: ../../shared/contracts/ban-list.json (architect's published copy
// in the cross-agent shared dir, used while worktrees are not yet merged).
const defaultBans = resolve(here, '..', '..', 'SECURITY.bans.json');
const sharedBans = resolve(here, '..', '..', 'shared', 'contracts', 'ban-list.json');
let bansPath;
if (bansOverride) bansPath = resolve(bansOverride);
else if (existsSync(defaultBans)) bansPath = defaultBans;
else if (existsSync(sharedBans)) bansPath = sharedBans;
else bansPath = defaultBans;

if (!existsSync(bansPath)) {
  process.stderr.write(`ban-check: missing ${bansPath}\n`);
  process.stdout.write(JSON.stringify({
    error: 'missing-bans-file',
    path: bansPath,
    detail: 'SECURITY.bans.json (architect contract) not found. Pass --bans <path> to override.',
  }) + '\n');
  process.exit(1);
}

let bans;
try {
  bans = JSON.parse(readFileSync(bansPath, 'utf8'));
} catch (e) {
  process.stderr.write(`ban-check: invalid JSON in ${bansPath}: ${e.message}\n`);
  process.stdout.write(JSON.stringify({ error: 'invalid-bans-json', path: bansPath, detail: e.message }) + '\n');
  process.exit(1);
}
if (!Array.isArray(bans)) {
  process.stderr.write(`ban-check: ${bansPath} must be a JSON array\n`);
  process.stdout.write(JSON.stringify({ error: 'bans-not-array', path: bansPath }) + '\n');
  process.exit(1);
}

const compiled = [];
for (const b of bans) {
  if (!b || typeof b !== 'object') continue;
  const { id, pattern, message, severity, related, flags } = b;
  if (!id || !pattern) continue;
  try {
    compiled.push({
      id,
      rx: new RegExp(pattern, flags || 'g'),
      message: message || '',
      severity: severity || 'P2',
      related: related || null,
    });
  } catch (e) {
    process.stderr.write(`ban-check: invalid regex for "${id}": ${e.message}\n`);
  }
}

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.svelte-kit', 'dist', 'build',
  'coverage', 'vendor', '__pycache__', 'target', '.venv', 'venv',
  '.pnpm', '.yarn', '.cache', 'out', '.supersecure', '.supercode',
]);

// Load .supersecureignore (gitignore-style) from the scan target root.
function compileGlob(glob) {
  let s = glob;
  let dirOnly = false;
  if (s.endsWith('/')) { dirOnly = true; s = s.slice(0, -1); }
  let rx = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '*' && s[i + 1] === '*') { rx += '.*'; i++; }
    else if (c === '*') { rx += '[^/]*'; }
    else if (c === '?') { rx += '[^/]'; }
    else if ('.+^$(){}[]\\|'.includes(c)) { rx += '\\' + c; }
    else { rx += c; }
  }
  if (rx.startsWith('/')) rx = '^' + rx.slice(1);
  else rx = '(^|/)' + rx;
  rx += dirOnly ? '(/|$)' : '(/|$)';
  return new RegExp(rx);
}
const ignorePatterns = [];
const ignoreFile = resolve(root, '.supersecureignore');
if (existsSync(ignoreFile)) {
  for (const line of readFileSync(ignoreFile, 'utf8').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    try { ignorePatterns.push(compileGlob(t)); } catch {}
  }
}
function isIgnored(rel) {
  for (const rx of ignorePatterns) if (rx.test(rel)) return true;
  return false;
}
const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp',
  '.mp4', '.mov', '.mp3', '.wav', '.zip', '.tar', '.gz', '.7z',
  '.pdf', '.exe', '.dll', '.so', '.dylib', '.bin', '.class', '.jar',
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.lock', '.lockb',
]);
const SCAN_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.astro',
  '.py', '.rb', '.php', '.go', '.java', '.kt', '.cs', '.scala',
  '.html', '.htm', '.md', '.json', '.yml', '.yaml', '.toml', '.env',
  '.sh', '.bash', '.zsh', '.sql', '.rs',
  '.rules', '.tf', '.hcl', '.txt', '.cfg', '.ini', '.conf',
]);

const findings = [];

function scanFile(p, rel) {
  let text;
  try {
    const st = statSync(p);
    if (st.size === 0 || st.size > 2_000_000) return;
    text = readFileSync(p, 'utf8');
  } catch { return; }
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 4000) continue;
    for (const b of compiled) {
      b.rx.lastIndex = 0;
      if (b.rx.test(line)) {
        findings.push({
          id: b.id,
          file: rel,
          line: i + 1,
          severity: b.severity,
          message: b.message,
          related: b.related,
          snippet: line.trim().slice(0, 300),
        });
      }
    }
  }
}

function walk(dir) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (e.isSymbolicLink()) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      const rel = relative(root, p) || p;
      if (isIgnored(rel + '/')) continue;
      walk(p);
    } else if (e.isFile()) {
      const rel = relative(root, p) || p;
      if (isIgnored(rel)) continue;
      const ext = extname(e.name).toLowerCase();
      if (SKIP_EXT.has(ext)) continue;
      if (ext !== '' && !SCAN_EXT.has(ext)) continue;
      scanFile(p, rel);
    }
  }
}

walk(root);

process.stdout.write(JSON.stringify(findings, null, 2) + '\n');
