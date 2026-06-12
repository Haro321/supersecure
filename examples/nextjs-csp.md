# Worked example — Next.js CSP hardening (`acme-web`)

**Stack:** Next.js 14 (app router) on Vercel. Server components + a handful of client components. One legacy inline `<script>` for Plausible. One third-party widget from `cdn.intercom.io`.

**Scope of the pass:** the CSP shape (currently `'unsafe-inline'` everywhere because "it broke when we tried to remove it"), the env-var posture (`NEXT_PUBLIC_*` ⇒ inlined into the client bundle), and frame-ancestors / clickjacking coverage.

The example walks the path from a CSP-shaped-but-not-actually-protective header to a proper nonce + `strict-dynamic` policy that closes the XSS escape hatch without breaking Plausible or Intercom. Five findings: one P1 (the CSP itself), one P1 (a `NEXT_PUBLIC_*` secret), and three P2/P3 hardening gaps.

---

## Before — what was there

`next.config.js`

```js
// Issue 1 (P1): CSP-shaped header with unsafe-inline + wildcards = no protection
const csp = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://*",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https://*",
].join('; ')

module.exports = {
  async headers() {
    return [{
      source: '/:path*',
      headers: [
        // Issue 2 (P2): shipping Report-Only forever — never enforces
        { key: 'Content-Security-Policy-Report-Only', value: csp },
        // Issue 3 (P3): no Permissions-Policy
        // Issue 4 (P2): no X-Frame-Options / frame-ancestors → clickjackable
      ],
    }]
  },
}
```

`.env.local` (committed)

```bash
# Issue 5 (P1): NEXT_PUBLIC_* is inlined into the client bundle
NEXT_PUBLIC_INTERCOM_APP_ID=lp9x...
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ...
NEXT_PUBLIC_OPENAI_API_KEY=sk-...    # ← P0-grade if real
```

`app/layout.tsx`

```tsx
export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <head>
        {/* Inline script for Plausible — currently the reason CSP allows unsafe-inline */}
        <script dangerouslySetInnerHTML={{ __html: `
          window.plausible = window.plausible || function(){(window.plausible.q=window.plausible.q||[]).push(arguments)}
        `}} />
        <script defer src="https://plausible.io/js/script.js" />
      </head>
      <body>{children}</body>
    </html>
  )
}
```

---

## Invocation

```text
/supersecure csp ./acme-web
/supersecure secrets ./acme-web        # to triage the .env.local situation
```

The CSP sub-flow reads `reference/csp.md`, runs `csp-eval.mjs` on the literal policy string, then on the live URL:

```bash
node skill/scripts/csp-eval.mjs "default-src 'self'; script-src 'self' 'unsafe-inline' https://*"
node skill/scripts/csp-eval.mjs https://acme-web.vercel.app
```

It returns: `unsafe-inline` in `script-src` ⇒ no protection; `https://*` wildcard ⇒ any S3-bucket-hosted JS is allowed; Report-Only header without an enforcing twin ⇒ logs violations but runs them anyway; missing `frame-ancestors` ⇒ clickjackable.

The secrets sub-flow runs `secret-scan.mjs` and flags any `NEXT_PUBLIC_*` key whose name contains `SECRET` / `KEY` / `TOKEN` as `no-next-public-secret` (`SECURITY.bans.json`).

---

## After — the fixes

The pattern: generate a nonce per request in middleware, write it into the CSP header *and* into a request header the layout can read, render every inline script with `nonce={nonce}` and every external script as `<Script strategy="afterInteractive" nonce={nonce} />`. `strict-dynamic` then lets nonced scripts load further scripts they trust, which is what makes the Plausible + Intercom case work without listing their domains.

`middleware.ts`

```ts
import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'

export function middleware(req: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64')

  const csp = [
    `default-src 'self'`,
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    `style-src 'self' 'nonce-${nonce}'`,
    `img-src 'self' blob: data:`,
    `connect-src 'self' https://plausible.io https://api-iam.intercom.io`,
    `frame-ancestors 'none'`,           // Fix for Issue 4
    `base-uri 'self'`,
    `object-src 'none'`,
    `form-action 'self'`,
    `upgrade-insecure-requests`,
  ].join('; ')

  const requestHeaders = new Headers(req.headers)
  requestHeaders.set('x-nonce', nonce)
  requestHeaders.set('Content-Security-Policy', csp)

  const res = NextResponse.next({ request: { headers: requestHeaders } })
  // Fix for Issue 1 + 2 — enforce, not Report-Only.
  res.headers.set('Content-Security-Policy', csp)
  // Fix for Issue 3 — disable powerful features by default.
  res.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), interest-cohort=()')
  res.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin')
  res.headers.set('X-Content-Type-Options', 'nosniff')
  return res
}

export const config = { matcher: '/((?!_next/static|_next/image|favicon.ico).*)' }
```

`app/layout.tsx`

```tsx
import { headers } from 'next/headers'
import Script from 'next/script'

export default function RootLayout({ children }) {
  const nonce = headers().get('x-nonce') ?? ''
  return (
    <html lang="en">
      <body>
        {children}
        <Script id="plausible-init" nonce={nonce} strategy="beforeInteractive">{`
          window.plausible = window.plausible || function(){(window.plausible.q=window.plausible.q||[]).push(arguments)}
        `}</Script>
        <Script src="https://plausible.io/js/script.js" nonce={nonce} strategy="afterInteractive" />
      </body>
    </html>
  )
}
```

`next.config.js`

```js
module.exports = {
  // headers() is now empty for the CSP — middleware.ts owns it because the nonce is per-request.
  // Static headers stay here:
  async headers() {
    return [{
      source: '/:path*',
      headers: [
        { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains; preload' },
      ],
    }]
  },
}
```

`.env.local` (now `.env.local` is NOT committed; example values are in `.env.example`):

```bash
# Server-only — no NEXT_PUBLIC_ prefix.
INTERCOM_SECRET_KEY=...
OPENAI_API_KEY=sk-...
# Public client identifier is OK to inline (it's not a secret):
NEXT_PUBLIC_INTERCOM_APP_ID=lp9x...
# Supabase anon key is server-injected at first request; never NEXT_PUBLIC_ unless you're sure it's RLS-safe.
```

A server-side proxy under `app/api/openai/route.ts` now wraps any OpenAI call — the key never goes near the browser.

Re-running `node skill/scripts/csp-eval.mjs https://acme-web.vercel.app` confirms the new shape: no `unsafe-inline`, no wildcard `*`, nonced inline scripts, `frame-ancestors 'none'`, enforce-mode. Plausible and Intercom both still load because `strict-dynamic` lets the nonced loader pull them in.

---

## Severity table

| # | Finding | Tier | Lever | Reference |
|---|---|---|---|---|
| 1 | `'unsafe-inline'` + `https://*` in `script-src` — CSP-shaped, not CSP-protective | **P1** | Nonce + `strict-dynamic` via middleware | [reference/csp.md](../skill/reference/csp.md) |
| 2 | `Content-Security-Policy-Report-Only` shipped to prod with no enforce | **P2** | Enforce, not Report-Only | [reference/csp.md](../skill/reference/csp.md) |
| 3 | No `Permissions-Policy` | **P3** | Disable camera/mic/geolocation/cohort | [reference/headers.md](../skill/reference/headers.md) |
| 4 | No `frame-ancestors` / `X-Frame-Options` — clickjackable | **P2** | `frame-ancestors 'none'` | [reference/headers.md](../skill/reference/headers.md), [reference/csp.md](../skill/reference/csp.md) |
| 5 | `NEXT_PUBLIC_OPENAI_API_KEY` — key inlined in client bundle | **P1** | Drop `NEXT_PUBLIC_` prefix; proxy server-side | [reference/secrets.md](../skill/reference/secrets.md), `no-next-public-secret` in [`SECURITY.bans.json`](../SECURITY.bans.json) |

Tiers cite the [severity ladder in `SECURITY.md`](../SECURITY.md#severity-ladder). #1 is P1 (not P0) because there's no current XSS sink in the codebase that the CSP would have stopped — the CSP is a *defense-in-depth* gap, not the load-bearing hole. #4 stays P2 because the app has no auth-changing actions on its public pages today; it would promote to P1 the moment a `Confirm` button lands in the layout.

#5 deserves a closer look: if `OPENAI_API_KEY` is the **production** key (not a sandbox key), this is a P0 secret leak (key rotation required immediately). Run `/supersecure secrets` to triage; the tier above assumes a sandbox/limited key.

## Follow-ups

```text
/supersecure probe https://acme-web.vercel.app    # verify nonces actually ship at the edge
/supersecure secrets ./acme-web                   # confirm no other NEXT_PUBLIC_* leaks
/supersecure xss ./acme-web                       # walk the input → output paths now that CSP is real
```
