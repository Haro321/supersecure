#!/usr/bin/env node
// Usage: probe-auth.mjs <url>
// LOAD-BEARING safety gate for any live probing. Reads .supersecure/authorized-targets.txt
// from cwd. Refuses unless: file exists, mtime within 30 days, target origin is listed verbatim.
// Output: {authorized, reason, origin, expires_in_days, file?}
// Reasons: "missing-file" | "stale-file" | "origin-not-listed" | "bad-url" | "ok"
// Exit 0 on success (even when authorized:false).
// Origin normalization: lowercase scheme+host[+:port if non-default], no path/query/fragment.

import { readFileSync, statSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

const url = process.argv[2];
if (!url) {
  process.stderr.write('Usage: probe-auth.mjs <url>\n');
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'bad-url', origin: null, expires_in_days: null,
    detail: 'no URL provided',
  }) + '\n');
  process.exit(0);
}

const TARGETS_FILE = join(resolve(process.cwd()), '.supersecure', 'authorized-targets.txt');
const MAX_AGE_DAYS = 30;
const MAX_AGE_MS = MAX_AGE_DAYS * 24 * 3600 * 1000;
// Frozen "now" for reproducibility — overridable for testing via SUPERSECURE_NOW (unix ms)
const now = (() => {
  const env = process.env.SUPERSECURE_NOW;
  if (env && /^\d+$/.test(env)) return parseInt(env, 10);
  return Date.now();
})();

function normalizeOrigin(s) {
  let u;
  try { u = new URL(s.trim()); } catch { return null; }
  const proto = u.protocol.toLowerCase();
  if (proto !== 'https:' && proto !== 'http:') return null;
  const host = u.hostname.toLowerCase();
  if (!host) return null;
  let port = u.port;
  if (port === '' || (proto === 'https:' && port === '443') || (proto === 'http:' && port === '80')) port = '';
  return `${proto}//${host}${port ? ':' + port : ''}`;
}

const origin = normalizeOrigin(url);
if (!origin) {
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'bad-url', origin: null, expires_in_days: null,
    detail: `Could not normalize "${url}" to a scheme+host[:port] origin (only http and https are supported).`,
    file: TARGETS_FILE,
  }, null, 2) + '\n');
  process.exit(0);
}

if (!existsSync(TARGETS_FILE)) {
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'missing-file', origin, expires_in_days: null,
    detail: `${TARGETS_FILE} does not exist. Create it with one origin per line.`,
    file: TARGETS_FILE,
  }, null, 2) + '\n');
  process.exit(0);
}

let st;
try { st = statSync(TARGETS_FILE); }
catch (e) {
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'missing-file', origin, expires_in_days: null,
    detail: `stat failed: ${e.message}`,
    file: TARGETS_FILE,
  }, null, 2) + '\n');
  process.exit(0);
}

const ageMs = now - st.mtimeMs;
const expiresInDays = Math.floor((MAX_AGE_MS - ageMs) / (24 * 3600 * 1000));

if (ageMs > MAX_AGE_MS) {
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'stale-file', origin, expires_in_days: expiresInDays,
    detail: `${TARGETS_FILE} was last modified ${Math.floor(ageMs / (24*3600*1000))} days ago; max age is ${MAX_AGE_DAYS} days. Touch the file or re-confirm authorization.`,
    file: TARGETS_FILE,
  }, null, 2) + '\n');
  process.exit(0);
}

let text;
try { text = readFileSync(TARGETS_FILE, 'utf8'); }
catch (e) {
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'missing-file', origin, expires_in_days: expiresInDays,
    detail: `read failed: ${e.message}`,
    file: TARGETS_FILE,
  }, null, 2) + '\n');
  process.exit(0);
}

const allowedOrigins = new Set();
for (const raw of text.split(/\r?\n/)) {
  const line = raw.replace(/#.*$/, '').trim();
  if (!line) continue;
  const norm = normalizeOrigin(line);
  if (norm) allowedOrigins.add(norm);
}

if (!allowedOrigins.has(origin)) {
  process.stdout.write(JSON.stringify({
    authorized: false, reason: 'origin-not-listed', origin, expires_in_days: expiresInDays,
    detail: `Origin "${origin}" is not listed in ${TARGETS_FILE}. Add the exact origin (scheme + host [+ port]) and re-run.`,
    file: TARGETS_FILE,
    listed_count: allowedOrigins.size,
  }, null, 2) + '\n');
  process.exit(0);
}

process.stdout.write(JSON.stringify({
  authorized: true, reason: 'ok', origin, expires_in_days: expiresInDays,
  file: TARGETS_FILE,
}, null, 2) + '\n');
process.exit(0);
