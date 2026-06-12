#!/usr/bin/env node
// Usage: taint-grep.mjs [dir] [--window N] [--sources <comma>] [--sinks <comma>]
// Generic source→sink grep. Default window: 10 lines.
// Output: array of {file, sourceLine, sinkLine, source, sink, snippet}

import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, resolve, relative, extname } from 'node:path';

const args = process.argv.slice(2);
let dirArg = null;
let WINDOW = 10;
let userSources = null;
let userSinks = null;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--window') WINDOW = parseInt(args[++i], 10) || 10;
  else if (a === '--sources') userSources = args[++i].split(',').map(s => s.trim()).filter(Boolean);
  else if (a === '--sinks') userSinks = args[++i].split(',').map(s => s.trim()).filter(Boolean);
  else if (!dirArg) dirArg = a;
}
const root = resolve(dirArg || '.');

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'coverage',
  'vendor', '__pycache__', 'target', '.venv', 'venv', 'out', '.cache',
]);
const EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx',
  '.py', '.rb', '.php', '.go', '.java', '.kt', '.cs',
  '.vue', '.svelte', '.astro',
]);

const SOURCE_PATTERNS = userSources || [
  // Node / Express / Koa / Fastify
  'req\\.body', 'req\\.query', 'req\\.params', 'req\\.cookies', 'req\\.headers',
  'request\\.body', 'request\\.query', 'request\\.params',
  'ctx\\.request\\.body', 'ctx\\.params', 'ctx\\.query',
  // Django
  'request\\.GET', 'request\\.POST', 'request\\.COOKIES', 'request\\.META',
  // Flask / FastAPI / Starlette
  'request\\.args', 'request\\.form', 'request\\.json', 'request\\.values',
  'request\\.cookies', 'request\\.headers',
  // Rails / PHP
  'params\\[', '\\$_GET\\[', '\\$_POST\\[', '\\$_REQUEST\\[', '\\$_COOKIE\\[',
  // Go
  'c\\.Query', 'c\\.Param', 'r\\.FormValue', 'r\\.URL\\.Query',
  // Spring
  '@RequestParam', '@PathVariable', '@RequestBody',
  // .NET
  'Request\\.Form', 'Request\\.QueryString',
];

const SINK_PATTERNS = userSinks || [
  // SQL / ORM
  '\\.query\\(', '\\.execute\\(', '\\.raw\\(', 'cursor\\.execute', 'session\\.execute',
  'Connection\\.query', 'pool\\.query',
  // Code exec
  '\\beval\\(', '\\bnew Function\\(', 'setTimeout\\(\\s*["\']', 'setInterval\\(\\s*["\']',
  'child_process\\.exec', 'child_process\\.spawn', 'execSync\\(', 'execFile\\(',
  'subprocess\\.(?:call|run|Popen)', 'os\\.system\\(', 'os\\.popen\\(',
  '`[^`]*\\$\\{',  // template-literal that may flow into a shell
  // DOM XSS
  '\\.innerHTML\\s*=', '\\.outerHTML\\s*=', 'document\\.write\\(',
  'dangerouslySetInnerHTML', 'v-html', '\\{@html ',
  // Template / response
  '\\bsendFile\\(', '\\bres\\.render\\(', '\\brender_template_string\\(',
  // Header / location
  '\\.setHeader\\(\\s*["\']Location', '\\.redirect\\(',
  // File system
  'fs\\.readFileSync\\(', 'fs\\.writeFileSync\\(', 'open\\(',
];

const SOURCE_RX = SOURCE_PATTERNS.map(p => new RegExp(p, 'g'));
const SINK_RX = SINK_PATTERNS.map(p => new RegExp(p, 'g'));

const findings = [];

function findHits(line, rxs) {
  const hits = [];
  for (const rx of rxs) {
    rx.lastIndex = 0;
    let m;
    while ((m = rx.exec(line)) !== null) hits.push(m[0]);
  }
  return hits;
}

function scanFile(p, rel) {
  let text;
  try { text = readFileSync(p, 'utf8'); } catch { return; }
  if (text.length > 1_000_000) return;
  const lines = text.split(/\r?\n/);

  const lineSources = new Array(lines.length);
  const lineSinks = new Array(lines.length);
  const lineVarFromSource = new Array(lines.length);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 4000) { lineSources[i] = []; lineSinks[i] = []; lineVarFromSource[i] = []; continue; }
    lineSources[i] = findHits(line, SOURCE_RX);
    lineSinks[i] = findHits(line, SINK_RX);
    // var-from-source detection
    lineVarFromSource[i] = [];
    const asgn = /(?:^|\b)(?:const|let|var|String|val)?\s*([A-Za-z_$][\w$]*)\s*[:=]\s*(.+)$/.exec(line);
    if (asgn) {
      const srcs = findHits(asgn[2], SOURCE_RX);
      if (srcs.length) lineVarFromSource[i].push({ var: asgn[1], sources: srcs });
    }
  }

  for (let i = 0; i < lines.length; i++) {
    if (!lineSinks[i].length) continue;
    const line = lines[i];

    // Case 1: source appears on the same line as the sink
    if (lineSources[i].length) {
      findings.push({
        file: rel,
        sourceLine: i + 1,
        sinkLine: i + 1,
        source: lineSources[i][0],
        sink: lineSinks[i][0],
        snippet: line.trim().slice(0, 300),
      });
      continue;
    }

    // Case 2: trace a tainted variable through WINDOW lines above
    let attributed = false;
    for (let j = Math.max(0, i - WINDOW); j < i; j++) {
      for (const { var: v, sources } of lineVarFromSource[j]) {
        // Cheap: does the sink line mention this variable name?
        const idRx = new RegExp(`\\b${v}\\b`);
        if (idRx.test(line)) {
          findings.push({
            file: rel,
            sourceLine: j + 1,
            sinkLine: i + 1,
            source: sources[0],
            sink: lineSinks[i][0],
            snippet: `${lines[j].trim()} | ${line.trim()}`.slice(0, 400),
          });
          attributed = true;
          break;
        }
      }
      if (attributed) break;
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
      if (!EXT.has(extname(e.name).toLowerCase())) continue;
      try { if (statSync(p).size > 1_000_000) continue; } catch { continue; }
      scanFile(p, relative(root, p) || p);
    }
  }
}

walk(root);

// Dedupe: same (file, sourceLine, sinkLine, sink)
const seen = new Map();
for (const f of findings) {
  const key = `${f.file}|${f.sourceLine}|${f.sinkLine}|${f.sink}`;
  if (!seen.has(key)) seen.set(key, f);
}
process.stdout.write(JSON.stringify([...seen.values()], null, 2) + '\n');
