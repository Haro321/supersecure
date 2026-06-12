#!/usr/bin/env node
// Usage: redirect-check.mjs [dir]
// Taint grep: HTTP request sources → redirect sinks (open-redirect heuristic).
// Output: array of {file, sourceLine, sinkLine, source, sink, snippet}

import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, resolve, relative, extname } from 'node:path';

const root = resolve(process.argv[2] || '.');

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'coverage',
  'vendor', '__pycache__', 'target', '.venv', 'venv', 'out',
]);
const EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx',
  '.py', '.rb', '.php', '.go', '.java', '.kt', '.cs', '.scala',
  '.vue', '.svelte', '.astro',
]);

const WINDOW = 10;

// Sources — captures the user-controlled expression
const SOURCE_RX = [
  /\breq\.(?:query|body|params|cookies|headers)(?:\.[A-Za-z_$][\w$]*)+/g,
  /\brequest\.(?:GET|POST|args|form|json|values|cookies|headers)\b[^,;)\n]{0,80}/g,
  /\brequest\.json(?:\(\))?\b[^,;)\n]{0,80}/g,
  /\bparams\[[^\]\n]+\]/g,
  /\bparams\.require\([^)]*\)\.permit\b/g,
  /\bc\.Query\([^)]*\)/g,
  /\bc\.Param\([^)]*\)/g,
  /\b@RequestParam\b[^,;)\n]{0,80}/g,
  /\b\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]\n]+\]/g,
  /\bForm\.\w+\.Value\b/g,
];

// Sinks — first capture group should be the argument
// Per-extension sink rules. Most-specific wins for each language.
const SINKS_BY_EXT = {
  node: [
    { rx: /\b(?:res|response|ctx|reply)\.redirect\s*\(\s*([^)]+)\)/g, name: 'res.redirect' },
    { rx: /\b(?:res|response)\.location\s*\(\s*([^)]+)\)/g, name: 'res.location' },
    { rx: /\bres\.writeHead\s*\(\s*30[1278]\s*,\s*\{[^}]*['"]Location['"]\s*:\s*([^,}]+)/g, name: 'writeHead(Location:)' },
    { rx: /\bredirect\s*\(\s*([^)]+)\)/g, name: 'redirect()' },
  ],
  py: [
    { rx: /\bHttpResponseRedirect\s*\(\s*([^)]+)\)/g, name: 'HttpResponseRedirect' },
    { rx: /\bredirect\s*\(\s*([^)]+)\)/g, name: 'redirect()' },
    { rx: /\bRedirectResponse\s*\(\s*([^)]+)\)/g, name: 'RedirectResponse' },
  ],
  rb: [
    { rx: /\bredirect_to\s+([^\n#;]+)/g, name: 'redirect_to' },
    { rx: /\bredirect_back\s+[^,]*,\s*fallback_location:\s*([^,\n]+)/g, name: 'redirect_back' },
  ],
  php: [
    { rx: /\bheader\s*\(\s*['"]Location:\s*['"]\s*\.\s*([^)]+)\)/gi, name: 'header(Location)' },
  ],
  java: [
    { rx: /\b(?:return\s+)?["']redirect:["']\s*\+\s*([A-Za-z_$][\w$]*)/g, name: 'spring redirect:' },
    { rx: /\bsendRedirect\s*\(\s*([^)]+)\)/g, name: 'sendRedirect' },
  ],
  go: [
    { rx: /\bhttp\.Redirect\s*\([^,]+,[^,]+,\s*([^,]+),/g, name: 'http.Redirect' },
    { rx: /\bc\.Redirect\s*\(\s*\d+\s*,\s*([^)]+)\)/g, name: 'c.Redirect' },
  ],
  cs: [
    { rx: /\bResponse\.Redirect\s*\(\s*([^)]+)\)/g, name: 'Response.Redirect' },
  ],
};

const EXT_TO_LANG = {
  '.js': 'node', '.mjs': 'node', '.cjs': 'node', '.jsx': 'node',
  '.ts': 'node', '.tsx': 'node', '.vue': 'node', '.svelte': 'node', '.astro': 'node',
  '.py': 'py',
  '.rb': 'rb',
  '.php': 'php',
  '.java': 'java', '.kt': 'java', '.scala': 'java',
  '.go': 'go',
  '.cs': 'cs',
};

function exprMatches(expr, src) {
  // Lightweight: does the sink argument textually contain the source expression?
  return expr.includes(src);
}

function findSourcesIn(text) {
  const hits = [];
  for (const rx of SOURCE_RX) {
    rx.lastIndex = 0;
    let m;
    while ((m = rx.exec(text)) !== null) hits.push(m[0]);
  }
  return hits;
}

const findings = [];

function scanFile(p, rel) {
  let text;
  try { text = readFileSync(p, 'utf8'); } catch { return; }
  if (text.length > 1_000_000) return;
  const ext = extname(p).toLowerCase();
  const lang = EXT_TO_LANG[ext];
  const sinks = lang ? SINKS_BY_EXT[lang] : null;
  if (!sinks) return;
  const lines = text.split(/\r?\n/);

  // Build a per-line source map: for each line, list of source-expressions
  const lineSources = new Array(lines.length).fill(null).map(() => []);
  // Build a per-line variable assignment map: var = <source-expression>
  const lineVarFromSource = new Array(lines.length).fill(null).map(() => []);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 2000) continue;
    const srcs = findSourcesIn(line);
    if (srcs.length) lineSources[i].push(...srcs);
    // Variable assignment forms: `const x = req.query.next`, `x = request.GET.get('next')`, etc.
    const asgn = /(?:^|\b)(?:const|let|var|final|String|var)?\s*([A-Za-z_$][\w$]*)\s*[:=]\s*(.+)$/.exec(line);
    if (asgn) {
      const v = asgn[1];
      const expr = asgn[2];
      const inSrcs = findSourcesIn(expr);
      if (inSrcs.length) lineVarFromSource[i].push({ var: v, sources: inSrcs });
    }
  }

  // For each line, look for sinks; check direct source-in-sink or trace back to a tainted variable.
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 2000) continue;
    for (const { rx, name } of sinks) {
      rx.lastIndex = 0;
      let m;
      while ((m = rx.exec(line)) !== null) {
        const arg = (m[1] || '').trim();
        if (!arg) continue;
        // Direct: source pattern present in sink arg
        const directSrcs = findSourcesIn(arg);
        if (directSrcs.length) {
          findings.push({
            file: rel,
            sourceLine: i + 1,
            sinkLine: i + 1,
            source: directSrcs[0],
            sink: name,
            snippet: line.trim().slice(0, 200),
          });
          continue;
        }
        // Indirect: arg references a variable that was assigned from a source in the last WINDOW lines
        const idMatch = /\b([A-Za-z_$][\w$]*)\b/.exec(arg);
        if (!idMatch) continue;
        const wantVar = idMatch[1];
        if (/^["'`]/.test(arg)) continue; // string literal
        for (let j = Math.max(0, i - WINDOW); j < i; j++) {
          for (const { var: v, sources } of lineVarFromSource[j]) {
            if (v === wantVar) {
              findings.push({
                file: rel,
                sourceLine: j + 1,
                sinkLine: i + 1,
                source: sources[0],
                sink: name,
                snippet: `${lines[j].trim()} | ${line.trim()}`.slice(0, 300),
              });
              break;
            }
          }
        }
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
      walk(p);
    } else if (e.isFile()) {
      const ext = extname(e.name).toLowerCase();
      if (!EXT.has(ext)) continue;
      try {
        if (statSync(p).size > 1_000_000) continue;
      } catch { continue; }
      scanFile(p, relative(root, p) || p);
    }
  }
}

walk(root);

// Dedupe: same (file, sourceLine, sinkLine, source) → keep first match (most-specific rule per language).
const seen = new Map();
for (const f of findings) {
  const key = `${f.file}|${f.sourceLine}|${f.sinkLine}|${f.source}`;
  if (!seen.has(key)) seen.set(key, f);
}
process.stdout.write(JSON.stringify([...seen.values()], null, 2) + '\n');
