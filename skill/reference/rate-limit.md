# Rate limits

## What it is

A rate limit caps how many of a given action a client can perform in a window. The point isn't *just* DDoS protection — that's CDN/WAF territory. The application-layer reasons are: **slow password brute-force to dictionary speed**, **stop account enumeration via signup/forgot-password timing**, **bound credential-stuffing attempts**, **cap LLM/API spend**, **defeat ReDoS by short-circuiting expensive regex**, and **make scraping cost the attacker more than the data is worth**.

Without rate limits, every other auth control matters less: bcrypt cost factor 12 doesn't matter if the attacker gets 10⁶ tries per second.

## How it fails

- **No limit on `/login`**: 10-million-tries-a-day credential stuffing against a list of leaked password hashes.
- **No limit on `/forgot-password`**: enumerates valid emails by response timing or wording ("we sent a link" vs "no account found").
- **Per-IP-only limit**: residential proxies make this dust. Per-user and per-account limits are the real defense.
- **Limit on the wrong key**: per-route per-IP misses the abuse pattern of "10 IPs each calling 20 endpoints once."
- **Limit only on the client side**: trivial to remove. Server is the only authority.
- **No backoff**: hitting the limit returns 429 immediately on the next request; doesn't punish the noisy client. Use exponential backoff.
- **ReDoS via expensive regex**: nested quantifier like `(a+)+$` against a 50KB input ties up an event loop for minutes. Ban-list `no-redos-email-regex`. The rate-limit story here is "ship `RE2` or pre-validate length before regex."
- **Race condition on the counter**: two parallel requests both read `count=4`, both write `count=5` — limit of 5 becomes 6 (or 50). Use atomic increments (Redis `INCR`) or DB row locks.

## How to detect

- **Static (source review)**:
  - Grep handler decorators for rate-limit usage: `grep -RE "(rate_limit|throttle|RateLimited|@Limit|express-rate-limit|slowapi)"`.
  - Inventory all auth endpoints (`/login`, `/signup`, `/forgot-password`, `/verify`, `/mfa`) and confirm each has a limit attached.
  - For ReDoS: `node skill/scripts/ban-check.mjs <dir>` flags `no-redos-email-regex`.
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Send a handful of HEADs with `X-Forwarded-For` variations and check for 429:
    ```bash
    for i in {1..30}; do curl -s -o /dev/null -w "%{http_code}\n" -X POST "$URL/login" \
      -H "Content-Type: application/json" -d '{"email":"a@b","password":"x"}'; done | sort | uniq -c
    ```
    No 429 in 30 tries on a login endpoint is a finding. **Do not** send real credentials; do not exceed 30 tries (that's brute-force territory).

## How to fix

Canonical pattern:

- **Per-user** (when authenticated) is the strongest key.
- **Per-account/email** for unauthenticated auth endpoints — `forgot-password` is keyed by `email`, not IP.
- **Per-IP** as a secondary backstop, with **CIDR aggregation** to defeat per-IP cycling.
- **Sliding window** > fixed window (fixed lets bursts at the window edge double the rate).
- **Exponential backoff**: 1st violation → 1s; 2nd → 2s; 3rd → 4s; capped at a few minutes.
- **Distributed store** (Redis) so multiple app instances see the same counter.
- **`Retry-After` header** on 429.

### Stack snippets

**Express (`express-rate-limit` + `rate-limit-redis`)**:
```js
import rateLimit from 'express-rate-limit';
import RedisStore from 'rate-limit-redis';
import { createClient } from 'redis';
const redis = createClient(); await redis.connect();

const loginLimiter = rateLimit({
  store: new RedisStore({ sendCommand: (...args) => redis.sendCommand(args) }),
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyGenerator: (req) => req.body.email ?? req.ip,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
});
app.post('/login', loginLimiter, handler);
```

**Next.js (App Router with `upstash/ratelimit`)**:
```ts
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';
const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(10, '15 m'),
  analytics: true,
});
export async function POST(req: Request) {
  const body = await req.json();
  const key = body.email ?? req.headers.get('x-forwarded-for') ?? 'anon';
  const { success, reset } = await ratelimit.limit(`login:${key}`);
  if (!success) {
    return new Response('rate-limited', { status: 429, headers: { 'Retry-After': String(reset) } });
  }
  // ... login
}
```

**Django (`django-ratelimit`)**:
```python
from django_ratelimit.decorators import ratelimit
@ratelimit(key='post:email', rate='10/15m', block=True)
@ratelimit(key='ip', rate='100/h', block=True)
def login(request):
    ...
```
Pair with `django-axes` for lockout-on-N-failed-attempts.

**Flask (`flask-limiter`)**:
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
limiter = Limiter(app=app, key_func=get_remote_address, storage_uri='redis://localhost')
@app.post('/login')
@limiter.limit('10 per 15 minutes', key_func=lambda: request.form.get('email') or request.remote_addr)
def login(): ...
```

**FastAPI (`slowapi`)**:
```python
from slowapi import Limiter
from slowapi.util import get_remote_address
limiter = Limiter(key_func=get_remote_address, storage_uri='redis://localhost')
app.state.limiter = limiter
@app.post('/login')
@limiter.limit('10/15minute')
async def login(request: Request, body: LoginIn):
    ...
```

**Rails (`rack-attack`)**:
```ruby
# config/initializers/rack_attack.rb
Rack::Attack.throttle('login/email', limit: 10, period: 15.minutes) do |req|
  req.params['email'] if req.path == '/login' && req.post?
end
Rack::Attack.throttle('login/ip', limit: 30, period: 15.minutes) { |req| req.ip if req.path == '/login' }
# config/application.rb -> config.middleware.use Rack::Attack
```

**Spring (Bucket4j)**:
```java
@Bean
RouterFunction<ServerResponse> rateLimitedLogin() {
  Bucket bucket = Bucket.builder()
    .addLimit(Bandwidth.classic(10, Refill.intervally(10, Duration.ofMinutes(15))))
    .build();
  // attach as a WebFilter; key by email on the request body
}
```
For session-app patterns: `bucket4j-spring-boot-starter` with Redis backend.

**Go (`golang.org/x/time/rate`)**: per-key token-bucket map; backstop with `httprate` middleware for per-IP.

**Static sites**: rate limiting belongs at the edge (Cloudflare Rules, Vercel Edge Config, Netlify Edge Functions). Avoid implementing in the browser.

### ReDoS specifics

- Use `RE2` (`re2-wasm` for Node, `google-re2` for Python, `re2j` for Java) on any regex applied to **user-supplied input**.
- Pre-cap input length before the regex runs (`if (input.length > 4096) return 400;`).
- Avoid nested quantifiers. The ban list flags `(.+)+`, `(.*)+`, `([^\s]+)+`.
- Email validation: prefer `validator.isEmail` (no catastrophic backtracking), not your own regex.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- No rate limit on `/login` or password-reset → **P1** (credential stuffing path).
- No rate limit on a password-verify endpoint behind auth (e.g., re-confirm before mass action) → **P2**.
- No rate limit on a public read endpoint that returns expensive data → **P2** / **P3** depending on cost.
- ReDoS regex on a request-path endpoint → **P2** (single request DoS).
- Per-IP-only limit, easily bypassed → **P3** hardening (still better than nothing; promotes to **P2** if abuse is observed).

## References

- OWASP: [Authentication Cheat Sheet — Rate limit](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#how-to-protect-against-credential-stuffing-attacks)
- CWE-307: [Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- CWE-1333: [Inefficient Regular Expression Complexity](https://cwe.mitre.org/data/definitions/1333.html)
- IETF draft: [RateLimit header fields for HTTP](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)
