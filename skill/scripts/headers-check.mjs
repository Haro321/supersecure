#!/usr/bin/env node
// Usage: headers-check.mjs <url>
// Fetch URL (HEAD first, GET fallback), report on security headers.
// Output: {url, finalUrl, status, headers, findings}

import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';

const url = process.argv[2];
if (!url) {
  process.stderr.write('Usage: headers-check.mjs <url>\n');
  process.exit(1);
}

const TIMEOUT_MS = 15000;
const MAX_REDIRECTS = 5;

function fetchHead(target, method, redirectsLeft) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(target); } catch (e) { return reject(new Error('bad-url: ' + e.message)); }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return reject(new Error('unsupported-protocol'));
    const lib = u.protocol === 'https:' ? httpsRequest : httpRequest;
    const req = lib({
      method,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      headers: {
        'User-Agent': 'supersecure/0.1 headers-check',
        'Accept': '*/*',
      },
      timeout: TIMEOUT_MS,
    }, (res) => {
      // Consume body so the socket can close
      res.resume();
      res.on('end', () => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirectsLeft > 0) {
          const next = new URL(res.headers.location, u).toString();
          fetchHead(next, method, redirectsLeft - 1).then(resolve, reject);
        } else {
          resolve({ status: res.statusCode, headers: res.headers, finalUrl: target });
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

async function fetchHeaders(target) {
  try {
    return await fetchHead(target, 'HEAD', MAX_REDIRECTS);
  } catch (e) {
    // Some servers reject HEAD; try GET
    return await fetchHead(target, 'GET', MAX_REDIRECTS);
  }
}

function lc(headers) {
  const out = {};
  for (const k of Object.keys(headers)) out[k.toLowerCase()] = headers[k];
  return out;
}

function evalHsts(value, isHttps) {
  if (!isHttps) {
    return { status: 'not-applicable', severity: 'P3', recommendation: 'HSTS only meaningful on HTTPS; redirect HTTP to HTTPS first.' };
  }
  if (!value) {
    return { status: 'missing', severity: 'P1', recommendation: 'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` (add `preload` after testing).' };
  }
  const m = /max-age\s*=\s*(\d+)/i.exec(value);
  const maxAge = m ? parseInt(m[1], 10) : 0;
  const hasSub = /includesubdomains/i.test(value);
  const issues = [];
  if (maxAge < 15552000) issues.push(`max-age=${maxAge} below 6 months (recommended ≥ 1 year)`);
  if (!hasSub) issues.push('missing includeSubDomains');
  if (issues.length) return { status: 'weak', severity: 'P2', recommendation: 'Strengthen HSTS: ' + issues.join('; ') };
  return { status: 'ok', severity: null, recommendation: null };
}

function evalCsp(value, reportOnly) {
  if (!value && !reportOnly) {
    return { status: 'missing', severity: 'P2', recommendation: 'Add a Content-Security-Policy header. Start with `default-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'none\'`.' };
  }
  if (!value && reportOnly) {
    return { status: 'weak', severity: 'P2', recommendation: 'Only Content-Security-Policy-Report-Only is set; enforce mode is required.' };
  }
  const issues = [];
  if (/'unsafe-inline'/.test(value)) issues.push("contains 'unsafe-inline' (allows inline scripts/styles)");
  if (/'unsafe-eval'/.test(value)) issues.push("contains 'unsafe-eval' (allows eval/Function)");
  if (/(?:^|[\s;])script-src[^;]*\*/.test(value)) issues.push('wildcard in script-src');
  if (/(?:^|[\s;])default-src[^;]*\*/.test(value)) issues.push('wildcard in default-src');
  if (!/default-src/.test(value)) issues.push('no default-src fallback declared');
  if (!/object-src/.test(value)) issues.push('no object-src (recommend object-src \'none\')');
  if (!/frame-ancestors/.test(value)) issues.push('no frame-ancestors directive');
  if (issues.length) return { status: 'weak', severity: 'P2', recommendation: 'CSP issues: ' + issues.join('; ') };
  return { status: 'ok', severity: null, recommendation: null };
}

function evalXfo(value, cspValue) {
  const cspFrameAncestors = cspValue && /frame-ancestors/i.test(cspValue);
  if (!value && !cspFrameAncestors) {
    return { status: 'missing', severity: 'P2', recommendation: 'Add `X-Frame-Options: DENY` (or use CSP `frame-ancestors \'none\'`).' };
  }
  if (cspFrameAncestors) return { status: 'ok', severity: null, recommendation: 'CSP frame-ancestors covers clickjacking control.' };
  if (!/^(DENY|SAMEORIGIN)$/i.test(value.trim())) {
    return { status: 'weak', severity: 'P2', recommendation: 'X-Frame-Options should be DENY or SAMEORIGIN; ALLOW-FROM is deprecated.' };
  }
  return { status: 'ok', severity: null, recommendation: null };
}

function evalXcto(value) {
  if (!value) return { status: 'missing', severity: 'P2', recommendation: 'Add `X-Content-Type-Options: nosniff`.' };
  if (!/nosniff/i.test(value)) return { status: 'weak', severity: 'P2', recommendation: 'X-Content-Type-Options must be exactly `nosniff`.' };
  return { status: 'ok', severity: null, recommendation: null };
}

function evalReferrer(value) {
  if (!value) return { status: 'missing', severity: 'P3', recommendation: 'Add `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).' };
  const weak = /^(unsafe-url|no-referrer-when-downgrade|origin-when-cross-origin)$/i.test(value.trim());
  if (weak) return { status: 'weak', severity: 'P3', recommendation: 'Tighten Referrer-Policy; prefer `strict-origin-when-cross-origin`, `same-origin`, or `no-referrer`.' };
  return { status: 'ok', severity: null, recommendation: null };
}

function evalPermissions(value) {
  if (!value) return { status: 'missing', severity: 'P3', recommendation: 'Add `Permissions-Policy` to disable unused browser APIs (e.g., `camera=(), microphone=(), geolocation=(), interest-cohort=()`).' };
  return { status: 'ok', severity: null, recommendation: null };
}

function evalInfo(headers) {
  const issues = [];
  if (headers['server']) issues.push(`Server: ${headers['server']}`);
  if (headers['x-powered-by']) issues.push(`X-Powered-By: ${headers['x-powered-by']}`);
  if (headers['x-aspnet-version']) issues.push(`X-AspNet-Version: ${headers['x-aspnet-version']}`);
  if (!issues.length) return { status: 'ok', severity: null, recommendation: null };
  return { status: 'weak', severity: 'P3', recommendation: 'Strip info-disclosure headers (' + issues.join(', ') + ').' };
}

(async () => {
  let res;
  try {
    res = await fetchHeaders(url);
  } catch (e) {
    process.stderr.write(`fetch error: ${e.message}\n`);
    process.stdout.write(JSON.stringify({ url, error: e.message }, null, 2) + '\n');
    process.exit(1);
  }
  const headers = lc(res.headers);
  const isHttps = new URL(res.finalUrl || url).protocol === 'https:';
  const wanted = [
    'strict-transport-security',
    'content-security-policy',
    'content-security-policy-report-only',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
    'cross-origin-opener-policy',
    'cross-origin-resource-policy',
    'cross-origin-embedder-policy',
    'server',
    'x-powered-by',
  ];
  const observed = {};
  for (const h of wanted) observed[h] = headers[h] || null;

  const csp = headers['content-security-policy'];
  const cspRO = headers['content-security-policy-report-only'];

  const findings = [];
  const push = (header, ev) => {
    if (ev.status === 'not-applicable' || ev.status === 'ok') return;
    findings.push({ header, status: ev.status, severity: ev.severity, recommendation: ev.recommendation });
  };
  push('Strict-Transport-Security', evalHsts(headers['strict-transport-security'], isHttps));
  push('Content-Security-Policy',   evalCsp(csp, !!cspRO));
  push('X-Frame-Options',           evalXfo(headers['x-frame-options'], csp));
  push('X-Content-Type-Options',    evalXcto(headers['x-content-type-options']));
  push('Referrer-Policy',           evalReferrer(headers['referrer-policy']));
  push('Permissions-Policy',        evalPermissions(headers['permissions-policy']));
  push('Server / X-Powered-By',     evalInfo(headers));

  const out = {
    url,
    finalUrl: res.finalUrl || url,
    status: res.status,
    headers: observed,
    findings,
  };
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
})();
