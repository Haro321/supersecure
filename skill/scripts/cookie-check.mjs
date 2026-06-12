#!/usr/bin/env node
// Usage: cookie-check.mjs <url>
// Fetch URL, inspect every Set-Cookie for Secure/HttpOnly/SameSite/Path/Domain.
// Output: array of {name, raw, attrs, findings}

import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';

const url = process.argv[2];
if (!url) {
  process.stderr.write('Usage: cookie-check.mjs <url>\n');
  process.exit(1);
}

let target;
try { target = new URL(url); } catch (e) {
  process.stderr.write(`bad URL: ${e.message}\n`);
  process.exit(1);
}

function fetchCookies(target, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const lib = target.protocol === 'https:' ? httpsRequest : httpRequest;
    const req = lib({
      method: 'GET',
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: target.pathname + target.search,
      headers: { 'User-Agent': 'supersecure/0.1 cookie-check', 'Accept': '*/*' },
      timeout: 15000,
    }, (res) => {
      res.resume();
      res.on('end', () => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirectsLeft > 0) {
          const next = new URL(res.headers.location, target);
          resolve(fetchCookies(next, redirectsLeft - 1));
        } else {
          const setCookie = res.headers['set-cookie'] || [];
          resolve({ status: res.statusCode, cookies: setCookie, isHttps: target.protocol === 'https:' });
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function parseCookie(raw) {
  const parts = raw.split(';').map(p => p.trim()).filter(Boolean);
  if (!parts.length) return null;
  const [first, ...rest] = parts;
  const eq = first.indexOf('=');
  if (eq < 0) return null;
  const name = first.slice(0, eq).trim();
  const value = first.slice(eq + 1).trim();
  const attrs = {
    Secure: false,
    HttpOnly: false,
    SameSite: null,
    Path: null,
    Domain: null,
    Max_Age: null,
    Expires: null,
    Partitioned: false,
  };
  for (const p of rest) {
    const eqi = p.indexOf('=');
    const k = (eqi < 0 ? p : p.slice(0, eqi)).trim().toLowerCase();
    const v = eqi < 0 ? true : p.slice(eqi + 1).trim();
    if (k === 'secure') attrs.Secure = true;
    else if (k === 'httponly') attrs.HttpOnly = true;
    else if (k === 'samesite') attrs.SameSite = String(v);
    else if (k === 'path') attrs.Path = String(v);
    else if (k === 'domain') attrs.Domain = String(v);
    else if (k === 'max-age') attrs.Max_Age = String(v);
    else if (k === 'expires') attrs.Expires = String(v);
    else if (k === 'partitioned') attrs.Partitioned = true;
  }
  return { name, value, attrs };
}

function looksSessionLike(name) {
  return /^(?:session|sid|jsessionid|phpsessid|connect\.sid|next-auth|auth|token|jwt|access_token|refresh_token|csrf|xsrf|remember|laravel_session|_session)/i.test(name);
}

function looksPrefixed(name) {
  return name.startsWith('__Host-') || name.startsWith('__Secure-');
}

function analyze(cookie, isHttps) {
  const f = [];
  const { name, attrs } = cookie;
  const session = looksSessionLike(name);

  if (isHttps && !attrs.Secure) {
    f.push({ severity: session ? 'P1' : 'P2', issue: 'missing-secure',
      recommendation: 'Add Secure attribute (HTTPS only).' });
  }
  if (session && !attrs.HttpOnly) {
    f.push({ severity: 'P1', issue: 'missing-httponly',
      recommendation: 'Session/auth cookies must be HttpOnly to mitigate XSS theft.' });
  } else if (!attrs.HttpOnly) {
    f.push({ severity: 'P3', issue: 'missing-httponly',
      recommendation: 'Consider HttpOnly unless JS needs to read this cookie.' });
  }
  if (!attrs.SameSite) {
    f.push({ severity: 'P2', issue: 'missing-samesite',
      recommendation: 'Set SameSite=Lax (or Strict for high-value session cookies).' });
  } else if (/^none$/i.test(attrs.SameSite) && !attrs.Secure) {
    f.push({ severity: 'P0', issue: 'samesite-none-without-secure',
      recommendation: 'SameSite=None requires Secure; browsers reject this cookie.' });
  } else if (/^none$/i.test(attrs.SameSite)) {
    f.push({ severity: 'P2', issue: 'samesite-none',
      recommendation: 'SameSite=None opens cross-site sends; justify the cross-site need and enable CSRF tokens.' });
  }
  if (attrs.Domain && attrs.Domain.startsWith('.')) {
    f.push({ severity: 'P3', issue: 'domain-prefix-dot',
      recommendation: 'Domain leading-dot is legacy syntax; modern browsers send to subdomains anyway. Drop the dot or scope tighter.' });
  }
  if (looksPrefixed(name)) {
    if (name.startsWith('__Host-')) {
      if (!attrs.Secure || attrs.Domain || attrs.Path !== '/') {
        f.push({ severity: 'P1', issue: 'host-prefix-violations',
          recommendation: '__Host- prefix requires Secure, no Domain, Path=/. Browser will reject otherwise.' });
      }
    } else if (name.startsWith('__Secure-') && !attrs.Secure) {
      f.push({ severity: 'P1', issue: 'secure-prefix-without-secure',
        recommendation: '__Secure- prefix requires Secure attribute. Browser will reject otherwise.' });
    }
  }
  return f;
}

(async () => {
  let res;
  try { res = await fetchCookies(target); }
  catch (e) {
    process.stderr.write(`fetch error: ${e.message}\n`);
    process.stdout.write(JSON.stringify({ url, error: e.message }, null, 2) + '\n');
    process.exit(1);
  }
  const out = [];
  for (const raw of res.cookies) {
    const parsed = parseCookie(raw);
    if (!parsed) continue;
    out.push({
      name: parsed.name,
      raw,
      attrs: parsed.attrs,
      findings: analyze(parsed, res.isHttps),
    });
  }
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
})();
