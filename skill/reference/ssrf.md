# SSRF — Server-Side Request Forgery (and Open Redirect)

## What it is

SSRF is when an attacker convinces your server to make an HTTP request to a destination the attacker controls or — more dangerously — a destination on your **internal network** that an external attacker cannot reach themselves. The classic prize is the cloud metadata endpoint (`169.254.169.254` on AWS/GCP/Azure) which returns IAM credentials.

This doc also covers **open redirect** as a folded sub-section (per CONTRACTS.md §3): an attacker hands you a URL via a parameter, you `302` the user there, the user trusts the source origin. It's a phishing primitive and an OAuth-flow takeover vector.

## How it fails

- **Direct fetch of user URL**: `fetch(req.body.url)` / `requests.get(request.GET['url'])` — attacker sends `url=http://169.254.169.254/latest/meta-data/iam/security-credentials/`. Ban-list `no-fetch-user-url`.
- **URL parser-vs-fetcher mismatch**: app parses `req.body.url` with a custom regex (`/^https:\/\/.*\.example\.com\//`) and then fetches — attacker uses `https://evil.example.com.attacker.com/` or `https://example.com@169.254.169.254/`. Parser sees `example.com`; fetcher resolves attacker host.
- **DNS rebinding**: app resolves the URL host once, validates, then re-resolves at fetch time. The attacker's DNS returns `1.2.3.4` (validation passes) then `127.0.0.1` (fetch hits localhost).
- **Schema bypass**: `gopher://`, `file://`, `dict://`, `ldap://` — any scheme that opens a TCP connection. `file:///etc/passwd` reads local files.
- **PDF/SVG/HTML rendering libs**: HTML-to-PDF (`wkhtmltopdf`, headless Chrome) and SVG renderers fetch external resources — `<img src="http://internal/admin">`, `<iframe src="...">`, `xlink:href`. Lock the renderer to a fixed allowlist.
- **Webhooks/integrations**: any endpoint that "calls a URL the user gives us" — Slack notifiers, Zapier-style triggers, OAuth `redirect_uri`. All are SSRF surface.

## Open redirect (folded)

- **Direct sink**: `res.redirect(req.query.next)` / `HttpResponseRedirect(request.GET['next'])`. Ban-list `no-open-redirect-pattern`.
- **OAuth `redirect_uri` mismatch**: provider validates a registered URI prefix only; attacker uses `https://app.example.com.evil.com/cb` or `https://app.example.com/cb?x=https://evil/...`.
- **Reflected `Location` injection**: an upstream returns a URL the server uses for `Location:`; attacker controls the upstream value.
- The fix is allowlisting: redirect targets are either **relative paths** (`/dashboard`) or members of an explicit list of fully-qualified origins you own. Anything else → 400, not 302.

## How to detect

- **Static (source review)**:
  - `node skill/scripts/ban-check.mjs <dir>` — flags `no-fetch-user-url` (SSRF) and `no-open-redirect-pattern` (redirect).
  - `node skill/scripts/taint-grep.mjs <dir>` — flows from request params to `fetch|axios|got|http.get|requests.get|httpx|HttpClient.execute`.
  - `node skill/scripts/redirect-check.mjs <dir>` — open-redirect taint-grep specifically.
  - Grep for OAuth callback regex: `grep -RE "redirect_uri.*startsWith|redirect_uri.*\\^"` — prefix match without anchoring is the classic mistake.
- **Live (probe)**:
  - Don't fuzz SSRF live. The "is this exploitable?" check is by definition an exfil attempt. Route to Burp Collaborator with authorization.

## How to fix

Canonical pattern for outbound fetches the user influences:

1. **Allowlist schemes** (`https` only, no `file://gopher://dict://ldap://`).
2. **Resolve the host**, get the IPs, **reject** any RFC1918 / link-local / loopback / metadata IPs. Re-resolve at connect time (DNS rebinding) by passing a fixed IP to the HTTP client and a `Host:` header for SNI.
3. **Allowlist the destination**, ideally to a fixed set of vetted domains.
4. **Disable redirects** on the fetcher, or follow redirects with the same validation re-applied at every hop.
5. **Egress firewall** in production — even if the app code is buggy, k8s `NetworkPolicy` / VPC route to a NAT denying internal CIDRs is the last line.

For redirects: allowlist relative paths and explicit external origins; otherwise reject.

### Stack snippets

**Express (URL fetcher)**:
```js
import { lookup } from 'node:dns/promises';
import ipaddr from 'ipaddr.js';
const ALLOWED_HOSTS = new Set(['files.partner.com']);

async function safeFetch(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== 'https:') throw new Error('scheme');
  if (!ALLOWED_HOSTS.has(u.hostname)) throw new Error('host');
  const { address } = await lookup(u.hostname);
  const ip = ipaddr.parse(address);
  if (ip.range() !== 'unicast' || ip.range() === 'loopback') throw new Error('range');
  // Connect by IP, send Host: header for TLS SNI.
  return fetch(`https://${address}${u.pathname}${u.search}`, {
    headers: { Host: u.hostname }, redirect: 'manual',
  });
}
```

**Express (redirect)**:
```js
const ALLOWED_RETURN = ['/dashboard', '/account', '/settings'];
app.get('/login/callback', (req, res) => {
  const next = req.query.next ?? '/dashboard';
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//')) {
    return res.status(400).send('invalid next');
  }
  res.redirect(next);
});
```

**Next.js**:
```ts
// app/api/fetch/route.ts — same shape as Express; never pass req.json().url straight to fetch.
// For redirects: import { redirect } from 'next/navigation'; redirect('/dashboard')
// Server actions returning a redirect: validate the target is in your allowlist first.
```

**Django**:
```python
from urllib.parse import urlparse
ALLOWED_RETURN = {'/dashboard', '/account'}
def login_callback(request):
    next_url = request.GET.get('next', '/dashboard')
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc or not next_url.startswith('/'):
        return HttpResponseBadRequest('invalid next')
    return HttpResponseRedirect(next_url)
# Django ships django.utils.http.url_has_allowed_host_and_scheme — use it:
from django.utils.http import url_has_allowed_host_and_scheme
if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={'app.example.com'}):
    return HttpResponseBadRequest()
```

**Flask**:
```python
from urllib.parse import urlparse, urljoin
from flask import request, redirect, abort
def is_safe(target):
    base = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    return test.scheme in ('http','https') and base.netloc == test.netloc
@app.get('/redirect')
def safe_redirect():
    nxt = request.args.get('next', '/')
    return redirect(nxt) if is_safe(nxt) else abort(400)
```

**FastAPI**: same `is_safe` helper as Flask; use `RedirectResponse(url=nxt, status_code=303)`. For URL fetchers wrap `httpx.AsyncClient` with the same allowlist + lookup pattern as Express.

**Rails**:
```ruby
# Rails ships redirect_to with :allow_other_host: false by default (since 7.0).
redirect_to params[:next], allow_other_host: false   # raises if cross-host
# Or use a hard allowlist:
ALLOWED = %w[/dashboard /account /settings]
redirect_to(ALLOWED.include?(params[:next]) ? params[:next] : '/')
```

**Spring**:
```java
@GetMapping("/redirect")
public String redirect(@RequestParam(defaultValue = "/dashboard") String next, HttpServletResponse res) {
    if (!next.startsWith("/") || next.startsWith("//")) {
        res.setStatus(400); return null;
    }
    return "redirect:" + next;
}
// For URL fetching: use a Spring RestClient configured with a CustomConnectionDetailsResolver
// that rejects RFC1918 hosts before opening a connection.
```

**Go (Gin/Echo)**: parse with `net/url`, look up with `net.LookupIP`, check ranges with `net.IP.IsLoopback() / IsPrivate()`. Use `http.Client{ CheckRedirect: func(...) error { return http.ErrUseLastResponse } }` to disable auto-follow.

**Static sites**: N/A — no server fetcher.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- Pre-auth SSRF reaching cloud metadata or internal admin → **P0** (credential theft).
- Authenticated SSRF reaching internal services → **P1**.
- Authenticated SSRF restricted to public internet (e.g., port-scan only) → **P2**.
- Open redirect on auth callback / OAuth flow → **P1** (phishing primitive against your domain).
- Open redirect on a non-auth surface → **P2**.

## References

- OWASP: [Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- OWASP: [Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- CWE-918: [Server-Side Request Forgery](https://cwe.mitre.org/data/definitions/918.html)
- CWE-601: [URL Redirection to Untrusted Site](https://cwe.mitre.org/data/definitions/601.html)
- AWS IMDSv2: [Use IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-use-IMDSv2.html)
