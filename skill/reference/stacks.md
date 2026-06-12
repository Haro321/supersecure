# Stacks — quick reference

## What it is

One-screen survival sheet for every supported stack: the **top-3 must-do hardenings** and the **top-3 must-avoid patterns** for each. Use this when you've identified the stack (`node skill/scripts/stack-detect.mjs <dir>`) and want the per-stack-specific starting checklist before reading the topic-specific docs.

Severity tags reference [`SECURITY.md` severity ladder](../../SECURITY.md#severity-ladder).

## How it fails

The whole-of-skill failure mode this doc addresses: a reviewer learns 10 generic anti-patterns and forgets the framework-specific knife-edges (Rails `params.permit!`, Next.js `NEXT_PUBLIC_`, Spring `enableDefaultTyping`). The right move on every audit is "read this doc for the stack first, then dive into the topic docs."

## How to detect

- **Static**: `node skill/scripts/stack-detect.mjs <dir>` returns `{framework, language, packageManager, deployHints}`. Branch on the framework value.
- **Live**: `Server:` header sometimes gives it away; usually you don't need to probe.

## How to fix

Use the per-stack snippet sections below as the starting set. Then read the topic refs (`xss.md`, `csrf.md`, etc.) for full coverage.

### Express (Node)

**Must do**
- `app.use(helmet())` for default security headers (HSTS, CSP-pre, frame-options, nosniff). See `reference/headers.md`.
- Use a CSRF library on cookie-auth routes (`csrf-csrf`); rely on `SameSite=Lax` only as defense in depth. See `reference/csrf.md`.
- Parameterize every SQL/Mongo query — never template-literal. See `reference/injection.md`.

**Must avoid**
- `eval`, `new Function`, `setTimeout("string")`, `require(req.body.module)` — all RCE [P0/P1].
- `cors({ origin: true })` on a credentialed endpoint — reflects every origin [P1, ban-list `no-cors-origin-true`].
- `Math.random()` for tokens / nonces — use `crypto.randomBytes` [P1, ban-list `no-math-random-for-secrets`].

### Next.js (Node)

**Must do**
- Read secrets via `process.env.X` (no prefix); only public values get `NEXT_PUBLIC_`. See `reference/secrets.md`.
- Default to React's auto-escaping; reach for `dangerouslySetInnerHTML` only on sanitized HTML (DOMPurify). See `reference/xss.md`.
- Set strict CSP in `next.config.js` headers and Subresource Integrity on cross-origin scripts. See `reference/csp.md`, `reference/supply-chain.md`.

**Must avoid**
- `NEXT_PUBLIC_*_SECRET` / `NEXT_PUBLIC_*_KEY` — anything `NEXT_PUBLIC_` ships to the browser [P0, ban-list `no-next-public-secret`].
- `dangerouslyAllowBrowser: true` on Anthropic/OpenAI SDKs — leaks the API key to every visitor [P0, ban-list `no-dangerously-allow-browser`].
- `dangerouslySetInnerHTML={{ __html: untrusted }}` — direct XSS sink [P1, ban-list `no-dangerously-set-inner-html`].

### Nest.js (Node)

**Must do**
- Use class-validator + `@UsePipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }))` to allowlist DTO fields (mass-assignment defense). See `reference/api.md`.
- Use Passport guards (`AuthGuard('jwt')`) on every protected route; never check auth in service layer only.
- Configure `helmet` and `csurf`/`csrf-csrf` middleware globally.

**Must avoid**
- `ValidationPipe({ whitelist: false })` defaults — accepts arbitrary fields and is the canonical Nest mass-assignment path.
- Returning the raw `User` entity (with `passwordHash`) instead of a DTO with `@Exclude()` on sensitive fields.
- Wide-open `@CrossOrigin()` decorators on credentialed routes.

### Django (Python)

**Must do**
- `MIDDLEWARE` includes `CsrfViewMiddleware`, `SecurityMiddleware`, `XFrameOptionsMiddleware`; set `SECURE_*` flags in `settings.py`.
- Use the ORM with kwargs (`User.objects.filter(email=email)`) or `.raw('... %s', [params])`; never `% / format / f-strings` into raw SQL.
- DRF serializers list `fields` explicitly; don't use `fields = '__all__'` on models with sensitive columns.

**Must avoid**
- `@csrf_exempt` on cookie-auth views [P1, ban-list `no-csrf-disabled-django`].
- `mark_safe(user_input)` / `{{ var|safe }}` on user-controlled values [P1, ban-list `no-django-mark-safe`].
- `DEBUG = True` in any prod env [P2, ban-list `no-django-debug-true-prod`].

### Flask (Python)

**Must do**
- Enable Flask-WTF CSRF globally (`CSRFProtect(app)`); never opt out on cookie-auth routes.
- Use `bleach.clean` on rich-text inputs before storing; rely on Jinja autoescape for plain text.
- Inject secrets from env; `SECRET_KEY = os.environ['FLASK_SECRET_KEY']`.

**Must avoid**
- `app.run(debug=True)` in prod — Werkzeug debugger is an RCE shell [P0, ban-list `no-flask-debug-true`].
- `yaml.load(f)` / `pickle.loads(payload)` on user input — both RCE [P0, ban-list `no-yaml-unsafe-load`, `no-pickle-loads-user-input`].
- `subprocess.run(..., shell=True)` with an f-string built from user input [P0, ban-list `no-shell-true-with-template`].

### FastAPI (Python)

**Must do**
- Define every body with a Pydantic model, `ConfigDict(extra='forbid')`; this is the mass-assignment defense.
- For cookie-auth routes, add `fastapi-csrf-protect`; pure bearer-token APIs don't need it.
- Generate OpenAPI; disable `/docs` and `/redoc` on public production unless under auth.

**Must avoid**
- Reading identity from the request body (`body.user_id`) — read it from the JWT/session.
- Catching `Exception` and returning the stack trace in the response — info disclosure.
- Running `uvicorn ... --reload` in production — same class as Flask debug=True.

### Rails (Ruby)

**Must do**
- Use Strong Parameters (`params.require(:user).permit(:name)`); never `params.permit!` (allows everything).
- `bcrypt`-backed `has_secure_password`; `ActiveSupport::SecurityUtils.secure_compare` for token equality.
- Rails 7+: Active Record encryption (`encrypts :ssn`) for sensitive columns.

**Must avoid**
- `skip_before_action :verify_authenticity_token` on cookie-auth controllers [P1, ban-list `no-csrf-disabled-rails`].
- `User.find(params[:id])` returning anyone's user via id-guess (BOLA) — scope to `current_user.users.find` instead.
- `raw(user_string)` / `html_safe` on user-controlled content [P1].

### Spring (Java)

**Must do**
- Configure a `SecurityFilterChain` bean; default authenticated for everything, opt-out per public route.
- Use parameterized JPA (`@Query` with `:param`) or `JdbcTemplate.query(..., ?, args)`; never string-concat SQL.
- `@PreAuthorize("@perm.canRead(#id, principal)")` for object-level checks (BOLA).

**Must avoid**
- `csrf().disable()` on a session-auth app [P1, ban-list `no-spring-disable-csrf`].
- `ObjectMapper.enableDefaultTyping()` / `activateDefaultTyping()` — Jackson RCE [P0, ban-list `no-jackson-default-typing`].
- Actuator endpoints (`/actuator/env`, `/actuator/heapdump`) exposed without auth [P0, see `reference/infra.md`].

### Go (Gin / Echo)

**Must do**
- Use `database/sql` with `?` placeholders or an ORM (`gorm`, `sqlc`); never `fmt.Sprintf` into SQL.
- Validate every input with `go-playground/validator` (struct tags) at the handler boundary.
- `csrf` middleware (`gorilla/csrf`) on cookie-auth routes.

**Must avoid**
- Reading identity from request body / headers when a session middleware already validated it.
- `tls.Config{InsecureSkipVerify: true}` on outbound clients [P0, equivalent to Node's `rejectUnauthorized: false`].
- `exec.Command("sh", "-c", userInput)` — use `exec.Command("convert", userPath, ...)` with argv [P0].

### .NET (ASP.NET Core)

**Must do**
- `services.AddAuthentication().AddJwtBearer(...)`; `services.AddAuthorization()` with policies; `[Authorize]` on every controller.
- `services.AddAntiforgery()`; `[ValidateAntiForgeryToken]` on session-auth POST/PUT/DELETE controllers.
- `services.AddDataProtection()` with key persistence (KeyVault or file system with permissions).

**Must avoid**
- `[IgnoreAntiforgeryToken]` on cookie-auth controllers.
- `Newtonsoft.Json` with `TypeNameHandling.All` — deserialization RCE equivalent to Jackson default typing.
- `IDistributedCache` / output cache containing user-specific data without keying by user.

### Cloudflare Pages / Vercel / Netlify (static + edge)

**Must do**
- Configure security headers via `_headers` (Cloudflare/Netlify), `vercel.json` `headers`, or `next.config.js` `headers()`. See `reference/headers.md`.
- Move any secret-using code to an Edge Function / server-side route; don't put `SECRET_KEY` in client code.
- Rate-limit at the edge for auth-like endpoints (Cloudflare Rules, Vercel Edge Config, Netlify Edge Functions).

**Must avoid**
- Build-time leaking of `*_SECRET` / `*_KEY` env vars into the static bundle (the public-prefix rules of `reference/secrets.md` apply per build tool).
- Open redirects in Edge Functions (`return Response.redirect(req.query.next)`) — allowlist targets.
- Shipping third-party scripts (`gtag`, analytics) without SRI on a high-traffic auth page.

### Static sites (plain HTML / Jekyll / Hugo / 11ty)

**Must do**
- Set strict CSP via `_headers` / `vercel.json` / `netlify.toml` / `.htaccess`.
- SRI on every cross-origin `<script>` / `<link rel=stylesheet>`.
- Force HTTPS at the platform layer; preload HSTS once you're confident no plaintext subdomain remains.

**Must avoid**
- Embedding `apiKey` / `secret` in the static HTML/JS — anything checked in or built in ships publicly.
- Loading user-provided URLs in iframes without `sandbox=`.
- `<script src=` to a CDN without `integrity=`.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

The "must avoid" entries above are tagged inline with their canonical severity. The general rules:

- Pre-auth code execution / data exfil — **P0** regardless of stack.
- Authenticated bypass / cross-user access (BOLA, CSRF without protection) — **P1**.
- Hardening gap without a current exploit path — **P3** unless paired with something else.

## References

- This doc cross-references every other reference doc in the skill.
- Per-stack official guides:
  - Express: [Security Best Practices for Production](https://expressjs.com/en/advanced/best-practice-security.html)
  - Next.js: [Security](https://nextjs.org/docs/app/building-your-application/configuring/security-headers)
  - Django: [Security in Django](https://docs.djangoproject.com/en/stable/topics/security/)
  - Flask: [Security Considerations](https://flask.palletsprojects.com/en/stable/web-security/)
  - FastAPI: [Security](https://fastapi.tiangolo.com/tutorial/security/)
  - Rails: [Security Guide](https://guides.rubyonrails.org/security.html)
  - Spring: [Spring Security Reference](https://docs.spring.io/spring-security/reference/)
