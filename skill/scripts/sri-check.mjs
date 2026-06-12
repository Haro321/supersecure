#!/usr/bin/env node
// Usage: sri-check.mjs <dir-or-file-or-url>
// Scan HTML for external <script src=...> and <link rel=stylesheet href=...> without `integrity`.
// Output: array of {file, line, tag, src, has_integrity, has_crossorigin, severity, recommendation}

import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, resolve, relative, extname } from 'node:path';
import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';

const arg = process.argv[2];
if (!arg) {
  process.stderr.write('Usage: sri-check.mjs <dir-or-file-or-url>\n');
  process.exit(1);
}

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'coverage',
  'vendor', '__pycache__', 'target', '.venv', 'venv', 'out',
]);

function fetchUrl(target, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(target); } catch (e) { return reject(new Error('bad-url: ' + e.message)); }
    const lib = u.protocol === 'https:' ? httpsRequest : httpRequest;
    const req = lib({
      method: 'GET',
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      headers: { 'User-Agent': 'supersecure/0.1 sri-check', 'Accept': 'text/html,*/*' },
      timeout: 15000,
    }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirectsLeft > 0) {
        res.resume();
        res.on('end', () => fetchUrl(new URL(res.headers.location, u).toString(), redirectsLeft - 1).then(resolve, reject));
        return;
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8'), url: target }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function isExternal(src) {
  if (!src) return false;
  if (/^(https?:)?\/\//i.test(src)) return true;
  // Bare domain heuristic
  if (/^[a-z0-9-]+\.[a-z]{2,}(\/|$)/i.test(src)) return true;
  return false;
}

const TAG_RX = /<(script|link)\b([^>]*?)\/?>/gi;
const ATTR_RX = /([a-z][a-z0-9:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;

function extractAttrs(attrBlob) {
  const attrs = {};
  let m;
  ATTR_RX.lastIndex = 0;
  while ((m = ATTR_RX.exec(attrBlob)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[key] = val;
  }
  return attrs;
}

function lineOf(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function scanHtml(label, text) {
  const out = [];
  let m;
  TAG_RX.lastIndex = 0;
  while ((m = TAG_RX.exec(text)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = extractAttrs(m[2]);
    if (tag === 'script') {
      const src = attrs.src;
      if (!src || !isExternal(src)) continue;
      out.push({
        file: label,
        line: lineOf(text, m.index),
        tag: 'script',
        src,
        has_integrity: !!attrs.integrity,
        has_crossorigin: !!attrs.crossorigin,
        severity: attrs.integrity ? 'P3' : 'P2',
        recommendation: attrs.integrity ? 'OK (integrity present)' :
          'Add `integrity="sha384-..."` and `crossorigin="anonymous"` to this <script> tag.',
      });
    } else if (tag === 'link') {
      const rel = (attrs.rel || '').toLowerCase();
      if (!/(stylesheet|modulepreload|preload)/.test(rel)) continue;
      const href = attrs.href;
      if (!href || !isExternal(href)) continue;
      out.push({
        file: label,
        line: lineOf(text, m.index),
        tag: 'link',
        src: href,
        rel,
        has_integrity: !!attrs.integrity,
        has_crossorigin: !!attrs.crossorigin,
        severity: attrs.integrity ? 'P3' : 'P2',
        recommendation: attrs.integrity ? 'OK (integrity present)' :
          'Add `integrity="sha384-..."` and `crossorigin="anonymous"` to this <link>.',
      });
    }
  }
  return out;
}

const findings = [];

(async () => {
  if (/^https?:\/\//i.test(arg)) {
    try {
      const res = await fetchUrl(arg);
      findings.push(...scanHtml(res.url || arg, res.body || ''));
    } catch (e) {
      process.stderr.write(`fetch error: ${e.message}\n`);
      process.stdout.write(JSON.stringify({ error: e.message }, null, 2) + '\n');
      process.exit(1);
    }
  } else {
    const root = resolve(arg);
    function walk(p) {
      let st;
      try { st = statSync(p); } catch { return; }
      if (st.isDirectory()) {
        let entries;
        try { entries = readdirSync(p, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
          if (e.isSymbolicLink()) continue;
          if (e.isDirectory()) {
            if (SKIP_DIRS.has(e.name)) continue;
            walk(join(p, e.name));
          } else if (e.isFile()) {
            const ext = extname(e.name).toLowerCase();
            if (ext === '.html' || ext === '.htm' || ext === '.ejs' || ext === '.njk' || ext === '.hbs' || ext === '.handlebars') {
              try {
                const text = readFileSync(join(p, e.name), 'utf8');
                findings.push(...scanHtml(relative(root, join(p, e.name)) || join(p, e.name), text));
              } catch {}
            }
          }
        }
      } else if (st.isFile()) {
        try {
          const text = readFileSync(p, 'utf8');
          findings.push(...scanHtml(p, text));
        } catch {}
      }
    }
    walk(root);
  }
  process.stdout.write(JSON.stringify(findings, null, 2) + '\n');
})();
