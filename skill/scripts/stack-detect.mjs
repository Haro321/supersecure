#!/usr/bin/env node
// Usage: stack-detect.mjs [dir]
// Reads package.json, requirements.txt, Gemfile, pom.xml, go.mod, *.csproj
// Output: {framework, language, packageManager, deployHints}

import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const dir = resolve(process.argv[2] || '.');

function readSafe(p) {
  try { return readFileSync(p, 'utf8'); } catch { return null; }
}

function listSafe(p) {
  try { return readdirSync(p); } catch { return []; }
}

const out = {
  dir,
  framework: null,
  language: null,
  packageManager: null,
  deployHints: [],
  manifests: [],
};

// --- JavaScript / TypeScript ---
const pkgPath = join(dir, 'package.json');
if (existsSync(pkgPath)) {
  out.manifests.push('package.json');
  out.language = 'JavaScript';
  let pkg = {};
  try { pkg = JSON.parse(readSafe(pkgPath) || '{}'); } catch {}
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  if (deps.typescript || existsSync(join(dir, 'tsconfig.json'))) out.language = 'TypeScript';
  if (deps.next) out.framework = 'Next.js';
  else if (deps['@nestjs/core']) out.framework = 'Nest.js';
  else if (deps['@remix-run/node'] || deps['@remix-run/react']) out.framework = 'Remix';
  else if (deps['@sveltejs/kit']) out.framework = 'SvelteKit';
  else if (deps.nuxt) out.framework = 'Nuxt';
  else if (deps.astro) out.framework = 'Astro';
  else if (deps.fastify) out.framework = 'Fastify';
  else if (deps.koa) out.framework = 'Koa';
  else if (deps.express) out.framework = 'Express';
  else if (deps.hono) out.framework = 'Hono';
  else if (deps.react) out.framework = 'React';
  else if (deps.vue) out.framework = 'Vue';
  // Package manager
  if (existsSync(join(dir, 'pnpm-lock.yaml'))) out.packageManager = 'pnpm';
  else if (existsSync(join(dir, 'yarn.lock'))) out.packageManager = 'yarn';
  else if (existsSync(join(dir, 'bun.lockb')) || existsSync(join(dir, 'bun.lock'))) out.packageManager = 'bun';
  else if (existsSync(join(dir, 'package-lock.json'))) out.packageManager = 'npm';
  else out.packageManager = 'npm';
}

// --- Python ---
const reqPath = join(dir, 'requirements.txt');
const pyproject = join(dir, 'pyproject.toml');
const pipfile = join(dir, 'Pipfile');
if (existsSync(reqPath) || existsSync(pyproject) || existsSync(pipfile)) {
  if (existsSync(reqPath)) out.manifests.push('requirements.txt');
  if (existsSync(pyproject)) out.manifests.push('pyproject.toml');
  if (existsSync(pipfile)) out.manifests.push('Pipfile');
  if (!out.language) out.language = 'Python';
  const blob = [readSafe(reqPath), readSafe(pyproject), readSafe(pipfile)].filter(Boolean).join('\n').toLowerCase();
  if (!out.framework) {
    if (/\bfastapi\b/.test(blob)) out.framework = 'FastAPI';
    else if (/\bdjango\b/.test(blob)) out.framework = 'Django';
    else if (/\bflask\b/.test(blob)) out.framework = 'Flask';
    else if (/\bstarlette\b/.test(blob)) out.framework = 'Starlette';
    else if (/\btornado\b/.test(blob)) out.framework = 'Tornado';
  }
  if (!out.packageManager) {
    if (existsSync(join(dir, 'poetry.lock'))) out.packageManager = 'poetry';
    else if (existsSync(join(dir, 'Pipfile.lock'))) out.packageManager = 'pipenv';
    else if (existsSync(join(dir, 'uv.lock'))) out.packageManager = 'uv';
    else out.packageManager = 'pip';
  }
}

// --- Ruby ---
const gemfile = join(dir, 'Gemfile');
if (existsSync(gemfile)) {
  out.manifests.push('Gemfile');
  if (!out.language) out.language = 'Ruby';
  const blob = (readSafe(gemfile) || '').toLowerCase();
  if (!out.framework) {
    if (/\brails\b/.test(blob)) out.framework = 'Rails';
    else if (/\bsinatra\b/.test(blob)) out.framework = 'Sinatra';
    else if (/\bhanami\b/.test(blob)) out.framework = 'Hanami';
  }
  if (!out.packageManager) out.packageManager = 'bundler';
}

// --- Java / Kotlin ---
const pom = join(dir, 'pom.xml');
const gradle = join(dir, 'build.gradle');
const gradleKts = join(dir, 'build.gradle.kts');
if (existsSync(pom) || existsSync(gradle) || existsSync(gradleKts)) {
  if (existsSync(pom)) out.manifests.push('pom.xml');
  if (existsSync(gradle)) out.manifests.push('build.gradle');
  if (existsSync(gradleKts)) out.manifests.push('build.gradle.kts');
  if (!out.language) out.language = existsSync(gradleKts) ? 'Kotlin' : 'Java';
  const blob = [readSafe(pom), readSafe(gradle), readSafe(gradleKts)].filter(Boolean).join('\n').toLowerCase();
  if (!out.framework) {
    if (/spring-boot|spring-framework|springframework/.test(blob)) out.framework = 'Spring';
    else if (/quarkus/.test(blob)) out.framework = 'Quarkus';
    else if (/micronaut/.test(blob)) out.framework = 'Micronaut';
    else if (/ktor/.test(blob)) out.framework = 'Ktor';
  }
  if (!out.packageManager) out.packageManager = existsSync(pom) ? 'maven' : 'gradle';
}

// --- Go ---
const goMod = join(dir, 'go.mod');
if (existsSync(goMod)) {
  out.manifests.push('go.mod');
  if (!out.language) out.language = 'Go';
  const blob = (readSafe(goMod) || '').toLowerCase();
  if (!out.framework) {
    if (/gin-gonic\/gin/.test(blob)) out.framework = 'Gin';
    else if (/labstack\/echo/.test(blob)) out.framework = 'Echo';
    else if (/gofiber\/fiber/.test(blob)) out.framework = 'Fiber';
    else if (/go-chi\/chi/.test(blob)) out.framework = 'Chi';
    else out.framework = 'Go (net/http)';
  }
  if (!out.packageManager) out.packageManager = 'go modules';
}

// --- PHP / Laravel ---
const composer = join(dir, 'composer.json');
if (existsSync(composer)) {
  out.manifests.push('composer.json');
  if (!out.language) out.language = 'PHP';
  const blob = (readSafe(composer) || '').toLowerCase();
  if (!out.framework) {
    if (/laravel\/framework/.test(blob)) out.framework = 'Laravel';
    else if (/symfony\//.test(blob)) out.framework = 'Symfony';
    else if (/slim\/slim/.test(blob)) out.framework = 'Slim';
  }
  if (!out.packageManager) out.packageManager = 'composer';
}

// --- .NET / C# ---
const csproj = listSafe(dir).filter(f => f.endsWith('.csproj') || f.endsWith('.fsproj'));
if (csproj.length) {
  csproj.forEach(f => out.manifests.push(f));
  if (!out.language) out.language = csproj.some(f => f.endsWith('.fsproj')) ? 'F#' : 'C#';
  const blob = csproj.map(f => readSafe(join(dir, f))).filter(Boolean).join('\n').toLowerCase();
  if (!out.framework) {
    if (/microsoft\.aspnetcore/.test(blob)) out.framework = 'ASP.NET Core';
    else if (/microsoft\.net\.sdk\.web/.test(blob)) out.framework = 'ASP.NET Core';
    else out.framework = '.NET';
  }
  if (!out.packageManager) out.packageManager = 'nuget';
}

// --- Static site (fallback when only HTML present) ---
if (!out.framework) {
  const files = listSafe(dir);
  if (files.some(f => f === 'index.html' || f === 'index.htm')) {
    out.framework = 'Static site';
    if (!out.language) out.language = 'HTML';
  }
}

// --- Deploy hints ---
const hints = [
  ['vercel', ['vercel.json', '.vercel']],
  ['netlify', ['netlify.toml', '_redirects', '_headers']],
  ['cloudflare', ['wrangler.toml', 'wrangler.jsonc']],
  ['fly.io', ['fly.toml']],
  ['railway', ['railway.toml']],
  ['render', ['render.yaml']],
  ['docker', ['Dockerfile', 'docker-compose.yml', 'compose.yaml']],
  ['kubernetes', ['k8s', 'kustomization.yaml', 'helm']],
  ['heroku', ['Procfile', 'app.json']],
  ['github-pages', ['.github/workflows/pages.yml', 'CNAME']],
  ['github-actions', ['.github/workflows']],
];
for (const [name, files] of hints) {
  if (files.some(f => existsSync(join(dir, f)))) out.deployHints.push(name);
}

process.stdout.write(JSON.stringify(out, null, 2) + '\n');
