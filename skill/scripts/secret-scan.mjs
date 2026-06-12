#!/usr/bin/env node
// Usage: secret-scan.mjs [dir]
// Regex scan for cloud/SaaS tokens, JWT secrets, DB URLs, committed .env files.
// Output: array of {file, line, type, severity, snippet}

import { readdirSync, statSync, readFileSync, existsSync } from 'node:fs';
import { join, resolve, relative } from 'node:path';
import { execFileSync } from 'node:child_process';

const root = resolve(process.argv[2] || '.');

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.svelte-kit', 'dist', 'build',
  'coverage', 'vendor', '__pycache__', 'target', '.venv', 'venv', '.tox',
  '.pnpm', '.yarn', '.cache', '.parcel-cache', '.turbo', 'out',
  '.supersecure', '.supercode',
]);
const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tif', '.tiff',
  '.mp4', '.mov', '.avi', '.mkv', '.webm', '.mp3', '.wav', '.ogg', '.flac',
  '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.class', '.jar', '.war',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.lock', '.lockb',
]);
const MAX_BYTES = 1_000_000;

// Load .supersecureignore (gitignore-style) from the scan root.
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

// (type, regex, severity, [optional context-check fn])
const RULES = [
  ['aws-access-key',        /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,                                        'P0'],
  ['aws-secret-key',        /(?:aws_secret_access_key|aws[_-]?secret)\s*[=:]\s*["']?([A-Za-z0-9+/]{40})["']?/gi, 'P0'],
  ['github-pat',            /\bgh[pousr]_[A-Za-z0-9]{36,251}\b/g,                                  'P0'],
  ['github-oauth',          /\bgho_[A-Za-z0-9]{36,251}\b/g,                                        'P0'],
  ['slack-token',           /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,                                   'P0'],
  ['stripe-live',           /\bsk_live_[A-Za-z0-9]{24,}\b/g,                                       'P0'],
  ['stripe-restricted',     /\brk_live_[A-Za-z0-9]{24,}\b/g,                                       'P0'],
  ['stripe-test',           /\bsk_test_[A-Za-z0-9]{24,}\b/g,                                       'P2'],
  ['google-api-key',        /\bAIza[0-9A-Za-z_\-]{35}\b/g,                                         'P1'],
  ['gcp-service-account',   /"type"\s*:\s*"service_account"/g,                                     'P0'],
  ['azure-storage-key',     /\bDefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}/g, 'P0'],
  ['azure-sas',             /\?sv=\d{4}-\d{2}-\d{2}&[^"'\s]*sig=[A-Za-z0-9%]{20,}/g,               'P1'],
  ['jwt',                   /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, 'P2'],
  ['private-key-pem',       /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,        'P0'],
  ['pkcs8',                 /-----BEGIN ENCRYPTED PRIVATE KEY-----/g,                              'P0'],
  ['ssh-rsa-private',       /-----BEGIN OPENSSH PRIVATE KEY-----/g,                                'P0'],
  ['mailgun',               /\bkey-[a-z0-9]{32}\b/g,                                               'P1'],
  ['sendgrid',              /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g,                     'P1'],
  ['twilio',                /\bSK[a-f0-9]{32}\b/g,                                                 'P1'],
  ['npm-token',             /\bnpm_[A-Za-z0-9]{36}\b/g,                                            'P0'],
  ['pypi-token',            /\bpypi-[A-Za-z0-9_-]{36,}\b/g,                                        'P0'],
  ['heroku-key',            /heroku[a-z_]*['"\s]*[:=]\s*['"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['"]/gi, 'P1'],
  ['db-url-postgres',       /\bpostgres(?:ql)?:\/\/[^\s:@/]+:[^\s@/]+@[^\s/]+/g,                   'P0'],
  ['db-url-mysql',          /\bmysql:\/\/[^\s:@/]+:[^\s@/]+@[^\s/]+/g,                             'P0'],
  ['db-url-mongo',          /\bmongodb(?:\+srv)?:\/\/[^\s:@/]+:[^\s@/]+@[^\s/]+/g,                 'P0'],
  ['db-url-redis',          /\bredis(?:s)?:\/\/[^\s:@/]*:[^\s@/]+@[^\s/]+/g,                       'P0'],
  ['amqp-creds',            /\bamqps?:\/\/[^\s:@/]+:[^\s@/]+@[^\s/]+/g,                            'P1'],
  // Generic credential assignments — high false-positive rate, P1
  ['generic-secret',        /\b(?:secret|password|passwd|pwd|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['"]([A-Za-z0-9+/_\-=]{16,})['"]/gi, 'P1'],
];

const findings = [];

function shouldSkipDir(name) {
  return name.startsWith('.') && name !== '.env' ? SKIP_DIRS.has(name) : SKIP_DIRS.has(name);
}

function looksBinary(buf) {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i++) if (buf[i] === 0) return true;
  return false;
}

function scanFile(path) {
  let buf;
  try {
    const st = statSync(path);
    if (!st.isFile() || st.size > MAX_BYTES || st.size === 0) return;
    buf = readFileSync(path);
  } catch { return; }
  if (looksBinary(buf)) return;
  const text = buf.toString('utf8');
  const rel = relative(root, path) || path;

  // Per-line scan
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 2000) continue;
    for (const [type, rx, sev] of RULES) {
      rx.lastIndex = 0;
      let m;
      // global flag — iterate
      while ((m = rx.exec(line)) !== null) {
        findings.push({
          file: rel,
          line: i + 1,
          type,
          severity: sev,
          snippet: line.trim().slice(0, 200),
        });
        if (!rx.global) break;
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
      const relDir = relative(root, p) || p;
      if (isIgnored(relDir + '/')) continue;
      walk(p);
    } else if (e.isFile()) {
      const relFile = relative(root, p) || p;
      if (isIgnored(relFile)) continue;
      // also flag committed .env files
      if (/^\.env(\..+)?$/.test(e.name) && !/\.example$|\.sample$|\.template$/.test(e.name)) {
        // Heuristic: if it's tracked by git, P0
        let tracked = null;
        try {
          execFileSync('git', ['ls-files', '--error-unmatch', relative(root, p)], { cwd: root, stdio: 'ignore' });
          tracked = true;
        } catch { tracked = false; }
        findings.push({
          file: relative(root, p) || p,
          line: 1,
          type: tracked ? 'committed-env-file' : 'env-file-present',
          severity: tracked ? 'P0' : 'P2',
          snippet: `.env-style file at ${e.name}`,
        });
        // still scan contents for embedded secrets
        scanFile(p);
        continue;
      }
      const dot = e.name.lastIndexOf('.');
      const ext = dot >= 0 ? e.name.slice(dot).toLowerCase() : '';
      if (SKIP_EXT.has(ext)) continue;
      scanFile(p);
    }
  }
}

walk(root);

process.stdout.write(JSON.stringify(findings, null, 2) + '\n');
