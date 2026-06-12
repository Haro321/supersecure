#!/usr/bin/env node
// Usage: csp-eval.mjs <"csp-string" | url>
// Parses a CSP, flags unsafe directives, missing default-src, mixed enforce/report-only.
// Output: {input, source, csp, directives, findings}

import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';

const arg = process.argv[2];
if (!arg) {
  process.stderr.write('Usage: csp-eval.mjs <"csp-string" | url>\n');
  process.exit(1);
}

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
      headers: { 'User-Agent': 'supersecure/0.1 csp-eval' },
      timeout: 15000,
    }, (res) => {
      res.resume();
      res.on('end', () => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirectsLeft > 0) {
          resolve(fetchUrl(new URL(res.headers.location, u).toString(), redirectsLeft - 1));
        } else {
          resolve({
            csp: res.headers['content-security-policy'] || null,
            reportOnly: res.headers['content-security-policy-report-only'] || null,
            status: res.statusCode,
          });
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function parseCsp(s) {
  const out = {};
  if (!s) return out;
  for (const raw of s.split(';')) {
    const part = raw.trim();
    if (!part) continue;
    const [name, ...rest] = part.split(/\s+/);
    if (!name) continue;
    out[name.toLowerCase()] = rest;
  }
  return out;
}

function evaluate(directives, mode) {
  const findings = [];
  const has = k => Object.prototype.hasOwnProperty.call(directives, k);
  const scriptSrc = directives['script-src'] || directives['script-src-elem'] || directives['default-src'];
  const styleSrc  = directives['style-src']  || directives['style-src-elem']  || directives['default-src'];

  if (!has('default-src')) {
    findings.push({ directive: 'default-src', severity: 'P2', issue: 'missing', recommendation: "Add `default-src 'self'` as a fallback for unset directives." });
  }
  if (!has('object-src') && !has('default-src')) {
    findings.push({ directive: 'object-src', severity: 'P2', issue: 'missing', recommendation: "Add `object-src 'none'` to block legacy plugins (Flash, etc.)." });
  } else if (has('object-src') && !directives['object-src'].includes("'none'")) {
    findings.push({ directive: 'object-src', severity: 'P3', issue: 'permissive', recommendation: "Set `object-src 'none'` unless plugins are required." });
  }
  if (!has('frame-ancestors')) {
    findings.push({ directive: 'frame-ancestors', severity: 'P2', issue: 'missing', recommendation: "Add `frame-ancestors 'none'` (replaces X-Frame-Options)." });
  }
  if (!has('base-uri')) {
    findings.push({ directive: 'base-uri', severity: 'P3', issue: 'missing', recommendation: "Add `base-uri 'self'` to block <base> tag injection." });
  }
  if (!has('form-action')) {
    findings.push({ directive: 'form-action', severity: 'P3', issue: 'missing', recommendation: "Add `form-action 'self'` to restrict form submission targets." });
  }
  if (!has('upgrade-insecure-requests')) {
    findings.push({ directive: 'upgrade-insecure-requests', severity: 'P3', issue: 'missing', recommendation: 'Add `upgrade-insecure-requests` to upgrade http subresources.' });
  }

  const checkSource = (name, vals) => {
    if (!vals) return;
    for (const v of vals) {
      const lower = v.toLowerCase();
      if (lower === "'unsafe-inline'") {
        findings.push({ directive: name, severity: 'P1', issue: 'unsafe-inline', recommendation: "Remove 'unsafe-inline'; use nonces or hashes (strict-dynamic for scripts)." });
      } else if (lower === "'unsafe-eval'") {
        findings.push({ directive: name, severity: 'P1', issue: 'unsafe-eval', recommendation: "Remove 'unsafe-eval'; eliminate eval/Function/new Function." });
      } else if (lower === "'unsafe-hashes'") {
        findings.push({ directive: name, severity: 'P2', issue: 'unsafe-hashes', recommendation: "Audit 'unsafe-hashes'; prefer nonces for inline event handlers." });
      } else if (v === '*') {
        findings.push({ directive: name, severity: 'P1', issue: 'wildcard', recommendation: `Wildcard in ${name} allows any origin; restrict to specific hosts.` });
      } else if (lower === 'data:' && (name === 'script-src' || name === 'default-src')) {
        findings.push({ directive: name, severity: 'P1', issue: 'data-scheme', recommendation: `data: scheme in ${name} permits inline-equivalent attacks; remove.` });
      } else if (lower === 'data:' && name === 'object-src') {
        findings.push({ directive: name, severity: 'P2', issue: 'data-scheme', recommendation: `data: in object-src is risky; prefer 'none'.` });
      } else if (lower === 'blob:' && name === 'script-src') {
        findings.push({ directive: name, severity: 'P2', issue: 'blob-scheme', recommendation: "blob: in script-src can enable bypass; audit usage." });
      } else if (/^https?:$/.test(lower)) {
        findings.push({ directive: name, severity: 'P1', issue: 'scheme-wildcard', recommendation: `${lower} scheme alone matches every host on that scheme; restrict to specific origins.` });
      }
    }
  };

  const sourceDirectives = [
    'default-src', 'script-src', 'script-src-elem', 'script-src-attr',
    'style-src', 'style-src-elem', 'style-src-attr',
    'img-src', 'connect-src', 'font-src', 'media-src', 'object-src',
    'child-src', 'frame-src', 'worker-src', 'manifest-src',
  ];
  for (const d of sourceDirectives) {
    if (has(d)) checkSource(d, directives[d]);
  }

  // 'strict-dynamic' guidance
  if (scriptSrc && scriptSrc.includes("'strict-dynamic'")) {
    if (!scriptSrc.some(v => /^'nonce-/.test(v) || /^'sha\d+-/.test(v))) {
      findings.push({ directive: 'script-src', severity: 'P2', issue: 'strict-dynamic-needs-nonce', recommendation: "'strict-dynamic' requires a matching nonce-* or sha*-* source." });
    }
  }

  // Report-only-only is weak in enforce mode
  if (mode === 'report-only') {
    findings.push({ directive: '(meta)', severity: 'P2', issue: 'report-only-without-enforce', recommendation: 'Move to enforced Content-Security-Policy after monitoring violations.' });
  }

  return findings;
}

(async () => {
  let csp = arg;
  let source = 'string';
  let reportOnly = null;
  if (/^https?:\/\//i.test(arg)) {
    try {
      const res = await fetchUrl(arg);
      csp = res.csp;
      reportOnly = res.reportOnly;
      source = 'url';
      if (!csp && !reportOnly) {
        process.stdout.write(JSON.stringify({
          input: arg,
          source: 'url',
          csp: null,
          directives: {},
          findings: [{ directive: '(none)', severity: 'P2', issue: 'no-csp-header', recommendation: 'No Content-Security-Policy header on response.' }],
        }, null, 2) + '\n');
        return;
      }
    } catch (e) {
      process.stderr.write(`fetch error: ${e.message}\n`);
      process.stdout.write(JSON.stringify({ input: arg, source: 'url', error: e.message }, null, 2) + '\n');
      process.exit(1);
    }
  }

  const enforceDirs = parseCsp(csp);
  const enforceFindings = csp ? evaluate(enforceDirs, 'enforce') : [];
  const reportFindings = reportOnly ? evaluate(parseCsp(reportOnly), 'report-only') : [];
  const findings = enforceFindings.concat(reportFindings);

  process.stdout.write(JSON.stringify({
    input: arg,
    source,
    csp,
    reportOnly,
    directives: enforceDirs,
    findings,
  }, null, 2) + '\n');
})();
