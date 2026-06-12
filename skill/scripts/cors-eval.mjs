#!/usr/bin/env node
// Usage: cors-eval.mjs <url>
// OPTIONS preflight + GET with 5 test origins; detects reflection, credentials+wildcard, exposed-headers leakage.
// Output: {url, tests: [...], findings: [...]}

import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';

const url = process.argv[2];
if (!url) {
  process.stderr.write('Usage: cors-eval.mjs <url>\n');
  process.exit(1);
}

let target;
try { target = new URL(url); } catch (e) {
  process.stderr.write(`bad URL: ${e.message}\n`);
  process.exit(1);
}

function send(target, method, origin) {
  return new Promise((resolve, reject) => {
    const lib = target.protocol === 'https:' ? httpsRequest : httpRequest;
    const headers = {
      'User-Agent': 'supersecure/0.1 cors-eval',
      'Accept': '*/*',
      'Origin': origin,
    };
    if (method === 'OPTIONS') {
      headers['Access-Control-Request-Method'] = 'GET';
      headers['Access-Control-Request-Headers'] = 'authorization,content-type';
    }
    const req = lib({
      method,
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: target.pathname + target.search,
      headers,
      timeout: 15000,
    }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function lc(h) { const o = {}; for (const k of Object.keys(h)) o[k.toLowerCase()] = h[k]; return o; }

const sameOrigin = `${target.protocol}//${target.host}`;
const host = target.host;
const flippedWww = host.startsWith('www.') ? host.slice(4) : `www.${host}`;
const wwwOrigin = `${target.protocol}//${flippedWww}`;

const TEST_ORIGINS = [
  { label: 'same-origin',   value: sameOrigin },
  { label: 'evil.com',      value: 'https://evil.com' },
  { label: 'null',          value: 'null' },
  { label: 'www-toggled',   value: wwwOrigin },
  { label: 'file-scheme',   value: 'file://' },
];

const tests = [];
const findings = [];

function analyze(label, sentOrigin, headers) {
  const acao = headers['access-control-allow-origin'];
  const acac = (headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
  const acaeHeaders = headers['access-control-expose-headers'] || '';
  const acam = headers['access-control-allow-methods'] || '';

  const obs = {
    origin: sentOrigin,
    label,
    acao: acao || null,
    acac,
    acam: acam || null,
    expose: acaeHeaders || null,
  };

  if (acao === '*' && acac) {
    findings.push({
      severity: 'P0',
      issue: 'wildcard-with-credentials',
      detail: 'Access-Control-Allow-Origin: * sent alongside Access-Control-Allow-Credentials: true. Browsers will reject but server intent is dangerous.',
      origin: sentOrigin,
    });
  }

  if (acao && acao.toLowerCase() === sentOrigin.toLowerCase() && label !== 'same-origin') {
    if (acac) {
      findings.push({
        severity: 'P0',
        issue: 'origin-reflection-with-credentials',
        detail: `Server reflected Origin "${sentOrigin}" and allows credentials. Any site can read authenticated responses.`,
        origin: sentOrigin,
      });
    } else {
      findings.push({
        severity: 'P1',
        issue: 'origin-reflection',
        detail: `Server reflected Origin "${sentOrigin}". Likely whitelist bypass; verify allowlist logic.`,
        origin: sentOrigin,
      });
    }
  }

  if (acao && acao.toLowerCase() === 'null' && sentOrigin === 'null') {
    findings.push({
      severity: 'P1',
      issue: 'null-origin-allowed',
      detail: 'Allowing Origin: null permits sandboxed iframes and data: URLs to access this endpoint.',
      origin: sentOrigin,
    });
  }

  if (acao === '*' && label !== 'same-origin') {
    findings.push({
      severity: 'P2',
      issue: 'wildcard-acao',
      detail: 'Access-Control-Allow-Origin: * is fine for public read-only APIs but risky for anything that returns user data.',
      origin: sentOrigin,
    });
  }

  if (acaeHeaders) {
    const lower = acaeHeaders.toLowerCase();
    const sensitive = ['authorization', 'cookie', 'set-cookie', 'x-auth-token', 'x-api-key', 'x-csrf-token'];
    const exposed = sensitive.filter(h => lower.includes(h));
    if (exposed.length) {
      findings.push({
        severity: 'P1',
        issue: 'sensitive-expose-headers',
        detail: `Access-Control-Expose-Headers leaks sensitive headers: ${exposed.join(', ')}`,
        origin: sentOrigin,
      });
    }
  }

  return obs;
}

(async () => {
  for (const o of TEST_ORIGINS) {
    let preflight = null, get = null;
    try {
      const r = await send(target, 'OPTIONS', o.value);
      preflight = { status: r.status, headers: lc(r.headers) };
    } catch (e) {
      preflight = { error: e.message };
    }
    try {
      const r = await send(target, 'GET', o.value);
      get = { status: r.status, headers: lc(r.headers) };
    } catch (e) {
      get = { error: e.message };
    }
    const result = { label: o.label, origin: o.value, preflight, get, observed: null };
    if (get && get.headers) result.observed = analyze(o.label, o.value, get.headers);
    else if (preflight && preflight.headers) result.observed = analyze(o.label, o.value, preflight.headers);
    tests.push(result);
  }

  // Dedupe findings by (issue, origin)
  const seen = new Set();
  const dedup = [];
  for (const f of findings) {
    const key = `${f.issue}:${f.origin}`;
    if (!seen.has(key)) { seen.add(key); dedup.push(f); }
  }

  process.stdout.write(JSON.stringify({ url, tests, findings: dedup }, null, 2) + '\n');
})();
