# Worked example — Static-site headers (`acme-docs`)

**Stack:** A docs site built with Astro, deployed three ways across environments — Vercel for preview, Netlify for staging, Cloudflare Pages for production. Three blog posts embed external `<script>` tags. One CTA `<form>` POSTs to a Cloudflare Worker. No login, no cookies, no auth.

**Scope of the pass:** the response headers shipped by each host (none today on Cloudflare; partial on Vercel; partial on Netlify), the SRI coverage on the three external scripts, and the CSP for the docs surface (currently nothing).

Four findings, all hardening gaps (the site has no auth surface and no user data → no P0/P1 candidates here). The point of this example is the **host-config-per-deployment-target** pattern — the build is identical; the host config differs. Every static-site shop runs into this.

---

## Before — what was there

`public/_headers` *(Cloudflare Pages: file does not exist — no headers at all)*

`netlify.toml` *(staging)*

```toml
[[headers]]
  for = "/*"
  [headers.values]
    # Issue 1 (P2): missing HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CSP
    X-Frame-Options = "SAMEORIGIN"
```

`vercel.json` *(preview)*

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Frame-Options", "value": "SAMEORIGIN" },
        { "key": "Strict-Transport-Security", "value": "max-age=2592000" }
      ]
    }
  ]
}
```

`src/components/embed-tweet.astro`

```astro
---
// Issue 2 (P2): external script with no SRI; CDN compromise = JS-in-our-origin
---
<script async src="https://platform.twitter.com/widgets.js"></script>
```

`src/components/embed-stripe-pricing-table.astro`

```astro
<script async src="https://js.stripe.com/v3/pricing-table.js"></script>
```

`src/components/embed-counter.astro`

```astro
<script defer data-domain="acme.dev" src="https://plausible.io/js/script.js"></script>
```

`src/layouts/Base.astro`

```astro
<!-- Issue 3 (P3): no <meta http-equiv="Content-Security-Policy"> fallback for the no-host-header case
     Issue 4 (P2): docs site has no CSP at any layer — XSS in a blog post would run unimpeded -->
```

---

## Invocation

```text
/supersecure headers ./acme-docs
/supersecure supply-chain ./acme-docs
/supersecure probe https://docs.acme.com   # for the live verification — file-gated
```

The headers flow loads `reference/headers.md`. The supply-chain flow loads `reference/supply-chain.md` and runs:

```bash
node skill/scripts/sri-check.mjs ./acme-docs        # walks built HTML for external <script>/<link>
node skill/scripts/sri-check.mjs https://docs.acme.com  # verifies the live HTML
```

It surfaces the three external scripts without `integrity=` and reports zero SRI coverage. Headers-check flags every missing header on Cloudflare and the weak HSTS on Vercel (30-day window — too short to count for HSTS).

The probe verb file-gates on `.supersecure/authorized-targets.txt`. Until the user adds `https://docs.acme.com` to that file (mtime within 30 days), `probe-auth.mjs` returns `authorized: false` and the live verification is skipped — the static checks still run.

---

## After — the fixes

**One CSP, three host-config formats.** Use a `meta http-equiv` fallback in the layout so the policy ships even if a host config is missed.

`src/layouts/Base.astro` (fallback CSP)

```astro
---
const CSP = [
  "default-src 'self'",
  // hashes for the three external scripts (run scripts/sri-check.mjs to get them)
  "script-src 'self' https://platform.twitter.com https://js.stripe.com https://plausible.io",
  "style-src 'self' 'unsafe-inline'",   // Astro inlines styles; the docs site has no user-controlled CSS
  "img-src 'self' data: https:",
  "connect-src 'self' https://plausible.io",
  "frame-src https://platform.twitter.com",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self' https://api.acme.com",
  "object-src 'none'",
  "upgrade-insecure-requests",
].join('; ')
---
<html>
  <head>
    <!-- Fallback only — the *real* CSP is set by the host header below.
         meta CSP cannot set frame-ancestors / sandbox / report-uri,
         but it's a safety net for misconfigured hosts. -->
    <meta http-equiv="Content-Security-Policy" content={CSP} />
  </head>
</html>
```

`public/_headers` *(Cloudflare Pages — newly created)*

```text
/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
  Content-Security-Policy: default-src 'self'; script-src 'self' https://platform.twitter.com https://js.stripe.com https://plausible.io; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://plausible.io; frame-src https://platform.twitter.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://api.acme.com; object-src 'none'; upgrade-insecure-requests
```

`netlify.toml` *(staging)*

```toml
[[headers]]
  for = "/*"
  [headers.values]
    Strict-Transport-Security = "max-age=31536000; includeSubDomains; preload"
    X-Content-Type-Options = "nosniff"
    X-Frame-Options = "DENY"
    Referrer-Policy = "strict-origin-when-cross-origin"
    Permissions-Policy = "camera=(), microphone=(), geolocation=(), interest-cohort=()"
    Content-Security-Policy = "default-src 'self'; script-src 'self' https://platform.twitter.com https://js.stripe.com https://plausible.io; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://plausible.io; frame-src https://platform.twitter.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://api.acme.com; object-src 'none'; upgrade-insecure-requests"
```

`vercel.json` *(preview)*

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload" },
        { "key": "X-Content-Type-Options",   "value": "nosniff" },
        { "key": "X-Frame-Options",          "value": "DENY" },
        { "key": "Referrer-Policy",          "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy",       "value": "camera=(), microphone=(), geolocation=(), interest-cohort=()" },
        { "key": "Content-Security-Policy",  "value": "default-src 'self'; script-src 'self' https://platform.twitter.com https://js.stripe.com https://plausible.io; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https://plausible.io; frame-src https://platform.twitter.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://api.acme.com; object-src 'none'; upgrade-insecure-requests" }
      ]
    }
  ]
}
```

`src/components/embed-tweet.astro` *(SRI added)*

```astro
<script async
  src="https://platform.twitter.com/widgets.js"
  integrity="sha384-PASTE_HASH_HERE"
  crossorigin="anonymous"></script>
```

How to compute the hash (one-shot, cache the result; CDN updates the script ⇒ you re-pin):

```bash
curl -sL https://platform.twitter.com/widgets.js | openssl dgst -sha384 -binary | openssl base64 -A
# → paste into integrity="sha384-..."
```

Repeat for `js.stripe.com` and `plausible.io`. Some CDNs version their URLs (`https://js.stripe.com/v3/`) — pin those URLs, not the unversioned alias.

After re-running `node skill/scripts/sri-check.mjs ./acme-docs`, SRI coverage is **3/3**. After re-running `node skill/scripts/headers-check.mjs https://docs.acme.com` (probe authorization permitting), all six headers report `status: ok` on each host.

---

## Severity table

| # | Finding | Tier | Lever | Reference |
|---|---|---|---|---|
| 1 | No HSTS / CSP / Permissions-Policy / Referrer-Policy on Cloudflare; weak 30-day HSTS on Vercel | **P2** | One `_headers` + one `vercel.json` + one `netlify.toml`; HSTS = 1y + preload | [reference/headers.md](../skill/reference/headers.md) |
| 2 | Three external `<script>` tags without `integrity=` / `crossorigin=` — CDN compromise = arbitrary JS in our origin | **P2** | SRI hashes per script; `crossorigin="anonymous"` on each | [reference/supply-chain.md](../skill/reference/supply-chain.md) |
| 3 | No `meta http-equiv="Content-Security-Policy"` fallback — host misconfig = no CSP at all | **P3** | Inline `<meta>` CSP in `Base.astro` as safety net | [reference/csp.md](../skill/reference/csp.md) |
| 4 | No CSP at any layer on the docs surface | **P2** | Explicit CSP with `script-src` allowlisting the three CDN hosts; `frame-ancestors 'none'` | [reference/csp.md](../skill/reference/csp.md) |

Tiers cite the [severity ladder in `SECURITY.md`](../SECURITY.md#severity-ladder). All findings are P2/P3 because the surface has no auth and no PII — there's no current attack path the missing controls would have blocked. They still matter as defense-in-depth: the first time a blog post embeds untrusted markdown, finding #4 promotes to P1 instantly.

This is the right tier-honesty stance for a docs site. The AI-slop failure mode is the opposite: tagging a missing `Permissions-Policy` on a static blog as P1 because "could expose camera." The site doesn't have camera-touching code. It's P3. Be honest.

## Follow-ups

```text
# Add docs.acme.com to .supersecure/authorized-targets.txt, then:
/supersecure probe https://docs.acme.com         # live confirm the headers actually ship
/supersecure supply-chain ./acme-docs            # SBOM + npm audit for the build deps
/supersecure csp ./acme-docs                     # walk the CSP once a blog post embeds anything user-rendered
```
