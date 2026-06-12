#!/usr/bin/env node
// Usage:
//   pin.mjs pin <command> [--commands <path>] [--cwd <dir>]
//   pin.mjs unpin <command> [--commands <path>] [--cwd <dir>]
//   pin.mjs list [--cwd <dir>]
//
// Reads shared/contracts/commands.json to validate the command. Creates (or removes)
// /<command>.md shortcuts in each harness dir present in <cwd>: .claude/commands/,
// .cursor/commands/, .continue/commands/, .aider/commands/.
// Output: {action, command, harnesses: [...], result: "ok|error", detail?}

import { existsSync, readFileSync, writeFileSync, unlinkSync, mkdirSync, readdirSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

const args = process.argv.slice(2);
if (!args.length) {
  process.stderr.write('Usage: pin.mjs <pin|unpin|list> <command> [--commands <path>] [--cwd <dir>]\n');
  process.exit(1);
}
const action = args[0];
let command = null;
let commandsOverride = null;
let cwdOverride = null;
for (let i = 1; i < args.length; i++) {
  const a = args[i];
  if (a === '--commands') commandsOverride = args[++i];
  else if (a === '--cwd') cwdOverride = args[++i];
  else if (!command) command = a;
}
const cwd = resolve(cwdOverride || process.cwd());

if (!['pin', 'unpin', 'list'].includes(action)) {
  process.stderr.write(`Unknown action: ${action}\n`);
  process.exit(1);
}
if (action !== 'list' && !command) {
  process.stderr.write(`Action "${action}" requires a command name.\n`);
  process.exit(1);
}

// Default: ../../shared/contracts/commands.json relative to script (worktree layout)
// Fallback: ../command-metadata.json (architect ships both, the source-of-truth is commands.json)
const defaultContract = resolve(here, '..', '..', 'shared', 'contracts', 'commands.json');
const altMetadata = resolve(here, 'command-metadata.json');
const commandsPath = commandsOverride
  ? resolve(commandsOverride)
  : (existsSync(defaultContract) ? defaultContract : altMetadata);

let registry = null;
if (action !== 'list') {
  if (existsSync(commandsPath)) {
    try { registry = JSON.parse(readFileSync(commandsPath, 'utf8')); }
    catch (e) {
      process.stdout.write(JSON.stringify({
        action, command, result: 'error',
        detail: `invalid commands.json at ${commandsPath}: ${e.message}`,
      }, null, 2) + '\n');
      process.exit(1);
    }
  } else {
    process.stdout.write(JSON.stringify({
      action, command, result: 'error',
      detail: `commands.json not found at ${commandsPath}; pass --commands <path>.`,
    }, null, 2) + '\n');
    process.exit(1);
  }
}

const commandsMap = registry ? (registry.commands || registry) : {};
const known = new Set(Object.keys(commandsMap));
for (const v of Object.values(commandsMap)) {
  for (const alias of v.aliases || []) known.add(alias);
}

const HARNESSES = [
  { name: 'claude-code',  dir: '.claude/commands' },
  { name: 'cursor',       dir: '.cursor/commands' },
  { name: 'continue',     dir: '.continue/commands' },
  { name: 'aider',        dir: '.aider/commands' },
];

function shortcutContent(verb, entry) {
  const blurb = (entry && entry.blurb) || `Run the supersecure ${verb} workflow.`;
  const ref = (entry && entry.reference) || `skill/reference/${verb}.md`;
  const script = entry && entry.script ? `\nIf relevant, run \`node skill/${entry.script}\` for structured data.\n` : '';
  return `---
description: ${blurb}
argument-hint: "${verb} target"
---
Run the \`supersecure\` skill's \`${verb}\` workflow.

Load: \`${ref}\` — follow its setup gates, then perform the verb on the target inferred from the user's message.
${script}
Cite SECURITY.md for severity tiers (P0–P3). Refuse offensive operations on unauthorized targets — see reference/probe.md.
`;
}

function presentHarnesses(cwd) {
  const present = [];
  for (const h of HARNESSES) {
    const base = join(cwd, dirname(h.dir));
    if (existsSync(base)) present.push({ ...h, base });
  }
  return present;
}

if (action === 'list') {
  const present = presentHarnesses(cwd);
  const installed = {};
  for (const h of present) {
    const dir = join(cwd, h.dir);
    if (!existsSync(dir)) { installed[h.name] = []; continue; }
    try {
      installed[h.name] = readdirSync(dir).filter(f => f.endsWith('.md'));
    } catch { installed[h.name] = []; }
  }
  process.stdout.write(JSON.stringify({
    action: 'list', cwd, harnesses_present: present.map(h => h.name),
    installed,
  }, null, 2) + '\n');
  process.exit(0);
}

const verb = command.replace(/^\//, '').toLowerCase();
let entry = commandsMap[verb];
if (!entry) {
  for (const [k, v] of Object.entries(commandsMap)) {
    if ((v.aliases || []).includes(verb)) { entry = v; break; }
  }
}

if (!entry) {
  process.stdout.write(JSON.stringify({
    action, command: verb, result: 'error',
    detail: `unknown command "${verb}"; not present in ${commandsPath}. Known: ${[...known].sort().join(', ')}`,
  }, null, 2) + '\n');
  process.exit(1);
}

const present = presentHarnesses(cwd);
if (!present.length) {
  process.stdout.write(JSON.stringify({
    action, command: verb, result: 'error',
    detail: `no harness directories detected in ${cwd}. Looked for: ${HARNESSES.map(h => dirname(h.dir)).join(', ')}`,
  }, null, 2) + '\n');
  process.exit(1);
}

const harnessOutcomes = [];
for (const h of present) {
  const cmdDir = join(cwd, h.dir);
  const file = join(cmdDir, `${verb}.md`);
  try {
    if (action === 'pin') {
      mkdirSync(cmdDir, { recursive: true });
      writeFileSync(file, shortcutContent(verb, entry), { encoding: 'utf8' });
      harnessOutcomes.push({ harness: h.name, dir: h.dir, file, status: 'pinned' });
    } else {
      if (existsSync(file)) {
        unlinkSync(file);
        harnessOutcomes.push({ harness: h.name, dir: h.dir, file, status: 'unpinned' });
      } else {
        harnessOutcomes.push({ harness: h.name, dir: h.dir, file, status: 'absent' });
      }
    }
  } catch (e) {
    harnessOutcomes.push({ harness: h.name, dir: h.dir, file, status: 'error', detail: e.message });
  }
}

const result = harnessOutcomes.some(o => o.status === 'error') ? 'error' : 'ok';
process.stdout.write(JSON.stringify({
  action, command: verb, cwd,
  result,
  harnesses: harnessOutcomes,
}, null, 2) + '\n');
process.exit(result === 'error' ? 1 : 0);
