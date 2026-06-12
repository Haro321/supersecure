# Infra

## What it is

Infra here is the **runtime container** for your app: Docker images, Kubernetes manifests, env files, debug-mode flags, admin interfaces, network exposure. The point isn't full IaC review — that's a separate skill — it's the configuration mistakes that turn a sound app into a one-curl-away ownership: `Flask debug=True` on a public port, a Mongo container with no auth, a debug endpoint enabled in prod.

## How it fails

- **`debug=True` in production**:
  - Flask `app.run(debug=True)` exposes Werkzeug's debugger, which is a **remote code execution shell** for anyone who can reach it. Ban-list `no-flask-debug-true`.
  - Django `DEBUG=True` leaks stack traces, settings, env values on every 5xx. Ban-list `no-django-debug-true-prod`.
  - Next.js dev mode in prod exposes source maps and HMR.
  - Rails `Rails.env == 'development'` shows the BetterErrors web console (RCE on prod).
- **Container running as root**: `Dockerfile` with no `USER` directive runs as UID 0. A container-escape CVE becomes host root.
- **Privileged mode / hostNetwork**: `privileged: true` or `hostNetwork: true` in a k8s Pod spec defeats the namespace boundary.
- **`docker run -p 0.0.0.0:6379:6379 redis`**: binding internal services to the public interface. Redis with no auth + public bind = takeover in minutes.
- **`.env` baked into the image**: `COPY . .` includes `.env`; `docker history` shows the layer; secrets distributed with every pull.
- **Latest tag in prod**: `FROM node:latest` rebuilds change under you. Pin to digest.
- **Outbound to metadata accessible** (cloud): IMDSv1 endpoints reachable means SSRF → IAM creds. Use IMDSv2.
- **Unauthenticated admin endpoints**: actuator (`/actuator/env`, `/actuator/heapdump`), `/debug`, `/metrics`, Mongo Express, phpMyAdmin, Adminer exposed without auth or behind a known default password.
- **Default Postgres / Mongo / Redis / Elasticsearch** with no auth bound to a public interface. Multiple ransomware campaigns target these specifically.
- **CI runner with privileged Docker socket**: `docker run -v /var/run/docker.sock:/var/run/docker.sock`. A compromised job is host root.

## How to detect

- **Static (source review)**:
  - Run `node skill/scripts/ban-check.mjs <dir>` — flags `no-flask-debug-true`, `no-django-debug-true-prod`.
  - Audit Dockerfiles: every `FROM` pinned to a digest, every container has a `USER` directive ≠ `root`, no `.env`/`.git`/`node_modules` copied in (`.dockerignore`).
  - Audit k8s manifests: `securityContext.runAsNonRoot: true`, `readOnlyRootFilesystem: true`, no `privileged: true`, no `hostNetwork: true`, no `hostPID: true`.
  - Grep compose/k8s for unauthenticated services: `grep -RE "image:\\s*(redis|mongo|elasticsearch|postgres|mysql).*$" docker-compose*.yml k8s/` and verify each has a password.
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Check for actuator / debug endpoints:
    ```bash
    for p in /actuator /actuator/env /actuator/heapdump /debug /api-docs /__/_dt /metrics /.env /.git/config /server-status; do
      curl -s -o /dev/null -w "$p %{http_code}\n" "$URL$p"
    done
    ```
    Any 200 / 401 on these is a finding (401 means the endpoint exists; 200 means it's wide open).

## How to fix

Canonical pattern:

1. **Prod ≠ dev**: every debug flag is env-gated and defaults off.
2. **Containers run as non-root** with a read-only root filesystem and a minimal base image (`distroless`, `alpine` slim, `chainguard`).
3. **Bind internal services to the internal network only**. Public ports go through a reverse proxy / ingress.
4. **Cloud metadata access** requires IMDSv2 (`HttpTokens: required` on AWS).
5. **Actuator / admin endpoints** behind a separate auth tier (mTLS, basic auth with a strong password, or a VPN).
6. **Secrets injected at runtime**, not baked into images. See `reference/secrets.md`.

### Stack snippets

**Express (production posture)**:
```js
if (process.env.NODE_ENV !== 'production') {
  app.use(errorhandler());                 // dev only; do NOT ship in prod
}
app.disable('x-powered-by');               // drop the framework fingerprint
app.use(helmet());                         // security headers
```

**Next.js**:
```js
// next.config.js
module.exports = {
  poweredByHeader: false,
  productionBrowserSourceMaps: false,      // don't ship source maps to prod
  // disable dev-server features in prod build automatically; just don't NODE_ENV=development on prod.
};
```

**Django**:
```python
# settings.py
DEBUG = os.environ.get('DJANGO_DEBUG') == '1'
ALLOWED_HOSTS = os.environ.get('ALLOWED_HOSTS', '').split(',')
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
```

**Flask**:
```python
# wsgi.py — for prod, run via gunicorn/uwsgi:
# gunicorn -w 4 -b 0.0.0.0:8000 wsgi:app
# Never: app.run(debug=True) or FLASK_DEBUG=1 in any prod env.
```

**FastAPI**:
```python
# prod boot: uvicorn main:app --workers 4 --no-reload --no-access-log (or with access log to a separate sink)
# Do NOT enable /docs and /redoc on a public production endpoint without auth:
app = FastAPI(docs_url=None, redoc_url=None) if PROD else FastAPI()
```

**Rails**:
```ruby
# config/environments/production.rb
config.consider_all_requests_local = false
config.force_ssl = true
config.action_dispatch.cookies_serializer = :json
config.log_tags = [:request_id]
# Disable webconsole in prod (it's in dev group already; verify Gemfile groups)
```

**Spring**:
```yaml
# application-prod.yml
spring.profiles.active: prod
management:
  endpoints:
    web:
      exposure:
        include: health,info    # NEVER expose env, heapdump, beans publicly
  endpoint:
    health:
      show-details: never
server:
  error:
    include-stacktrace: never
    include-message: never
```

**Dockerfile (production node)**:
```dockerfile
FROM node:20.18.0-bookworm-slim@sha256:abcd1234...
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY . .
RUN addgroup --gid 10001 app && adduser --uid 10001 --gid 10001 --disabled-password app
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD curl -fsS http://localhost:8080/health || exit 1
CMD ["node", "server.js"]
```
`.dockerignore`:
```
.git
.env*
node_modules
*.pem
*.key
.terraform
```

**Kubernetes (Pod spec)**:
```yaml
apiVersion: v1
kind: Pod
metadata: { name: web }
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    fsGroup: 10001
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: web
      image: registry.example/web@sha256:abcd...   # digest, not tag
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      resources:
        limits: { cpu: 500m, memory: 512Mi }
        requests: { cpu: 100m, memory: 128Mi }
      ports: [{ containerPort: 8080 }]
      env:
        - name: DB_URL
          valueFrom: { secretKeyRef: { name: app-secrets, key: db_url } }
```

**Docker Compose (dev only; don't ship to prod)**:
```yaml
services:
  redis:
    image: redis:7-alpine
    command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}"]
    ports: ["127.0.0.1:6379:6379"]   # bind to loopback, not 0.0.0.0
```

**AWS IMDSv2**:
```bash
aws ec2 modify-instance-metadata-options \
  --instance-id i-... \
  --http-tokens required \
  --http-put-response-hop-limit 1
```

**Static sites**: infra surface is mostly the build pipeline (see `reference/supply-chain.md`) and CDN config (TLS settings, security headers — see `reference/headers.md`, `reference/tls.md`).

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- `debug=True` on a publicly reachable Flask/Django/Rails app → **P0** (RCE via debugger).
- Container running as root with `privileged: true` → **P0** if reachable; **P1** otherwise.
- Public-bind DB/cache with no auth (`mongod` on `0.0.0.0:27017`) → **P0**.
- Actuator `/env` / `/heapdump` publicly accessible → **P0** (env / heap dump = secrets).
- Cloud metadata service IMDSv1 reachable from app pods → **P1** (paired with any SSRF, becomes **P0**).
- Latest-tag base image in prod, no digest pin → **P2** hardening.
- Missing `securityContext.runAsNonRoot` on a Pod that already runs as a non-root user → **P3** hygiene.

## References

- OWASP: [Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- OWASP: [Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- CIS Docker Benchmark, CIS Kubernetes Benchmark
- NIST SP 800-190 (Application Container Security)
- AWS IMDSv2: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-use-IMDSv2.html>
- CWE-489: [Active Debug Code](https://cwe.mitre.org/data/definitions/489.html)
- CWE-732: [Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
