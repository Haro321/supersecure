#!/usr/bin/env node
// Usage: context.mjs [dir]
// Sweeps cwd: detects stack, scope, compliance hints, threat-model presence,
// authorized-targets presence. Mirror of impeccable's context.mjs pattern.
// Output: {dir, stack, scope, complianceHints, threatModel, authTargets}

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const dir = resolve(process.argv[2] || '.');
const here = dirname(fileURLToPath(import.meta.url));

function readSafe(p) {
  try { return readFileSync(p, 'utf8'); } catch { return null; }
}

function listSafe(p) {
  try { return readdirSync(p); } catch { return []; }
}

// --- Stack (delegate to stack-detect.mjs) ---
let stack = { framework: null, language: null, packageManager: null, deployHints: [] };
try {
  const raw = execFileSync(process.execPath, [join(here, 'stack-detect.mjs'), dir], { encoding: 'utf8' });
  const parsed = JSON.parse(raw);
  stack = {
    framework: parsed.framework,
    language: parsed.language,
    packageManager: parsed.packageManager,
    deployHints: parsed.deployHints || [],
  };
} catch (e) {
  process.stderr.write(`stack-detect failed: ${e.message}\n`);
}

// --- Scope: api / frontend / fullstack / static-site / unknown ---
const top = listSafe(dir);
const hasApiHints = top.some(f => ['api', 'routes', 'handlers', 'controllers', 'pages'].includes(f))
  || top.some(f => f === 'server.js' || f === 'server.ts' || f === 'app.py' || f === 'main.go');
const hasFrontHints = top.some(f => ['public', 'static', 'assets', 'src/components', 'components'].includes(f))
  || top.some(f => /^(index|home)\.(html|tsx?|jsx?|vue|svelte)$/i.test(f));
const hasStaticOnly = top.some(f => f === 'index.html') && !top.some(f => f === 'package.json' || f === 'requirements.txt' || f === 'Gemfile' || f === 'go.mod' || f === 'pom.xml');
let scope = 'unknown';
if (hasStaticOnly) scope = 'static-site';
else if (hasApiHints && hasFrontHints) scope = 'fullstack';
else if (hasApiHints) scope = 'api';
else if (hasFrontHints) scope = 'frontend';
else if (stack.framework === 'Next.js' || stack.framework === 'Nuxt' || stack.framework === 'SvelteKit' || stack.framework === 'Remix') scope = 'fullstack';
else if (stack.framework === 'Express' || stack.framework === 'Fastify' || stack.framework === 'Django' || stack.framework === 'FastAPI' || stack.framework === 'Flask' || stack.framework === 'Spring' || stack.framework === 'Rails' || stack.framework === 'Laravel' || /^Go|Gin|Echo|Fiber|Chi/.test(stack.framework || '')) scope = 'api';

// --- Compliance hints (grep top-level + a few common subdirs) ---
const complianceHints = new Set();
function probe(text) {
  if (!text) return;
  const t = text.toLowerCase();
  if (/\bgdpr\b|cookie[-_ ]consent|data subject|right to erasure|article\s*\d+/.test(t)) complianceHints.add('GDPR');
  if (/\bhipaa\b|\bphi\b|protected health information|patient(?!ce)/.test(t)) complianceHints.add('HIPAA');
  if (/\bpci[-_ ]?dss?\b|cardholder|primary account number|\bpan\b/.test(t)) complianceHints.add('PCI-DSS');
  if (/\bccpa\b|california consumer privacy|do not sell|right to opt out/.test(t)) complianceHints.add('CCPA');
  if (/\bcoppa\b|children('s)? online privacy/.test(t)) complianceHints.add('COPPA');
  if (/\bsoc[-_ ]?2\b|trust services criteria/.test(t)) complianceHints.add('SOC2');
  if (/\biso[-_ ]?27001\b/.test(t)) complianceHints.add('ISO-27001');
  if (/stripe|braintree|adyen|checkout\.com/.test(t)) complianceHints.add('PCI-DSS');
}
const probeFiles = [
  'README.md', 'README', 'PRIVACY.md', 'privacy.md', 'COMPLIANCE.md',
  'package.json', 'requirements.txt', 'composer.json', 'Gemfile',
];
for (const f of probeFiles) {
  if (existsSync(join(dir, f))) probe(readSafe(join(dir, f)));
}
// shallow scan a couple of dirs
for (const sub of ['src', 'app', 'pages', 'lib']) {
  const subdir = join(dir, sub);
  if (existsSync(subdir)) {
    let entries = [];
    try { entries = readdirSync(subdir).slice(0, 40); } catch {}
    for (const e of entries) {
      const p = join(subdir, e);
      try {
        if (statSync(p).isFile() && /\.(md|json|ya?ml|toml)$/.test(e)) probe(readSafe(p));
      } catch {}
    }
  }
}

// --- Skill state files ---
const threatModel = existsSync(join(dir, '.supersecure', 'threatmodel.md'));
const authTargets = existsSync(join(dir, '.supersecure', 'authorized-targets.txt'));

const out = {
  dir,
  stack,
  scope,
  complianceHints: [...complianceHints].sort(),
  threatModel,
  authTargets,
};

if (!threatModel) process.stderr.write('NO_THREATMODEL (no .supersecure/threatmodel.md)\n');
if (!authTargets) process.stderr.write('NO_AUTH_TARGETS (no .supersecure/authorized-targets.txt)\n');

process.stdout.write(JSON.stringify(out, null, 2) + '\n');
