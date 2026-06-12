# Worked example — FastAPI auth hardening (`acme-svc`)

**Stack:** FastAPI + Postgres (SQLAlchemy) + JWT bearer auth for a B2B API. No browser surface — every caller is another service or a CLI. No MFA today, no rate limit, password hashing is whatever someone copied from a 2015 tutorial.

**Scope of the pass:** the password hash (`hashlib.md5`), the login throttle (none), the JWT verify (no algorithm pin), the username enumeration on `/auth/login` and `/auth/forgot`, and the per-tenant authorization on `/orders/{id}` (IDOR).

Five findings: two P0 (md5 + JWT pin), one P1 (no throttle on auth surface — pre-auth), one P1 (IDOR on orders — authenticated but mass impact), one P2 (enumeration).

---

## Before — what was there

`acme_svc/auth.py`

```python
import hashlib
from datetime import datetime, timedelta
import jwt
from fastapi import APIRouter, HTTPException
from sqlalchemy import text
from .db import engine

router = APIRouter(prefix='/auth')
JWT_SECRET = 'change-me-in-prod'   # Issue: hardcoded fallback hidden in source

# Issue 1 (P0): md5 is not a password hash.
def hash_password(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()

# Issue 2 (P2): different errors leak whether a user exists.
@router.post('/login')
def login(email: str, password: str):
    with engine.connect() as c:
        row = c.execute(text(f"SELECT id, pw_hash FROM users WHERE email = '{email}'")).first()
        if not row:
            raise HTTPException(404, 'No such user')
        if row.pw_hash != hash_password(password):
            raise HTTPException(401, 'Wrong password')
    # Issue 3 (P0): jwt.encode is fine; jwt.decode below has no algorithms pin
    token = jwt.encode({'sub': row.id, 'exp': datetime.utcnow() + timedelta(hours=24)},
                       JWT_SECRET)
    return {'token': token}

# Issue 3 (P0) — verify with no algorithm pin = alg:none / HS-vs-RS confusion
def current_user(authorization: str):
    token = authorization.removeprefix('Bearer ').strip()
    return jwt.decode(token, JWT_SECRET)
```

`acme_svc/orders.py`

```python
from fastapi import APIRouter, Depends
from .auth import current_user
from .db import session

router = APIRouter(prefix='/orders')

# Issue 4 (P1): authenticated but no tenant check → IDOR
@router.get('/{order_id}')
def get_order(order_id: int, user = Depends(current_user)):
    return session.query(Order).filter(Order.id == order_id).first()
```

`acme_svc/main.py`

```python
from fastapi import FastAPI
from .auth import router as auth
from .orders import router as orders

app = FastAPI()
app.include_router(auth)
app.include_router(orders)
# Issue 5 (P1): nothing throttles /auth/*
```

---

## Invocation

```text
/supersecure auth ./acme-svc
```

The auth flow loads `reference/auth.md` and `reference/jwt.md`, runs `ban-check.mjs` and `taint-grep.mjs`, then walks the auth and orders modules.

It surfaces:

- `hashlib.md5` on a password value (`no-md5-password` ban hit).
- `jwt.decode` without `algorithms=[...]` (`no-jwt-verify-without-algorithms` ban hit).
- f-string SQL with user input (`no-sql-template-literal` ban hit) — bonus P0 the user didn't ask for.
- `/auth/login` returns `404 No such user` vs `401 Wrong password` — enumeration.
- `/orders/{id}` has no tenant scoping — classic IDOR; tag mass impact ⇒ P1.
- No throttling on the auth surface — pre-auth ⇒ P1.

---

## After — the fixes

`acme_svc/auth.py`

```python
import os
from datetime import datetime, timedelta, timezone
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHash
from fastapi import APIRouter, HTTPException, Depends, Request
from sqlalchemy import select
from slowapi import Limiter
from slowapi.util import get_remote_address
from .db import async_session
from .models import User

router = APIRouter(prefix='/auth')
ph = PasswordHasher()                 # argon2id with library defaults
JWT_SECRET = os.environ['JWT_SECRET']  # no in-source fallback; KeyError if missing
JWT_ISS = 'acme-svc'
JWT_AUD = 'acme-clients'

limiter = Limiter(key_func=get_remote_address)

def hash_password(pw: str) -> str:
    return ph.hash(pw)

def verify_password(stored: str, candidate: str) -> bool:
    try:
        ph.verify(stored, candidate)
        return True
    except (VerifyMismatchError, InvalidHash):
        return False

# Fix for Issue 2 + Issue 5
@router.post('/login')
@limiter.limit('5/minute')
async def login(request: Request, email: str, password: str):
    async with async_session() as s:
        # Parameterized; no f-string SQL.
        row = (await s.execute(
            select(User.id, User.pw_hash, User.tenant_id).where(User.email == email)
        )).first()
    # Constant-time, identical-error response for both "no such user" and "wrong password".
    if row is None or not verify_password(row.pw_hash, password):
        raise HTTPException(401, 'Invalid credentials')
    token = jwt.encode({
        'sub': str(row.id),
        'tid': str(row.tenant_id),
        'iss': JWT_ISS, 'aud': JWT_AUD,
        'iat': datetime.now(timezone.utc),
        'exp': datetime.now(timezone.utc) + timedelta(minutes=15),
    }, JWT_SECRET, algorithm='HS256')
    return {'token': token, 'expires_in': 900}

# Fix for Issue 3 — algorithm pin + issuer + audience
def current_user(authorization: str | None = None) -> dict:
    if not authorization or not authorization.startswith('Bearer '):
        raise HTTPException(401, 'auth required')
    token = authorization[7:].strip()
    try:
        claims = jwt.decode(
            token, JWT_SECRET,
            algorithms=['HS256'],
            issuer=JWT_ISS,
            audience=JWT_AUD,
            options={'require': ['exp', 'iat', 'sub', 'tid']},
        )
    except jwt.PyJWTError:
        raise HTTPException(401, 'invalid token')
    return claims
```

`acme_svc/orders.py`

```python
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from .auth import current_user
from .db import async_session
from .models import Order

router = APIRouter(prefix='/orders')

# Fix for Issue 4 — tenant-scoped query; no client-supplied tenant_id.
@router.get('/{order_id}')
async def get_order(order_id: int, user: dict = Depends(current_user)):
    async with async_session() as s:
        row = (await s.execute(
            select(Order).where(Order.id == order_id, Order.tenant_id == user['tid'])
        )).scalar_one_or_none()
    if not row:
        # Same "not found" whether the row doesn't exist or belongs to another tenant.
        raise HTTPException(404, 'not found')
    return row
```

`acme_svc/main.py`

```python
from fastapi import FastAPI
from slowapi.middleware import SlowAPIMiddleware
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler
from .auth import router as auth, limiter
from .orders import router as orders

app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)
app.include_router(auth)
app.include_router(orders)
```

After a quick migration to re-hash passwords on next login (lazy rehash pattern), the posture is recoverable without a forced reset.

```python
# Drop-in pattern inside verify_password's caller:
# if verify_password(row.pw_hash, password):
#     if ph.check_needs_rehash(row.pw_hash):
#         row.pw_hash = ph.hash(password); await s.commit()
```

---

## Severity table

| # | Finding | Tier | Lever | Reference |
|---|---|---|---|---|
| 1 | `hashlib.md5(password)` — fast hash, rainbow-tabled | **P0** | `argon2.PasswordHasher` (or bcrypt cost ≥10) + lazy rehash | [reference/crypto.md](../skill/reference/crypto.md), `no-md5-password` |
| 2 | `/auth/login` returns 404 vs 401 — enumeration | **P2** | Single `401 Invalid credentials` for both cases | [reference/auth.md](../skill/reference/auth.md) |
| 3 | `jwt.decode(token, SECRET)` with no `algorithms=` — `alg:none` / HS-vs-RS confusion | **P0** | `algorithms=['HS256']`, issuer, audience, require list | [reference/jwt.md](../skill/reference/jwt.md), `no-jwt-verify-without-algorithms` |
| 4 | `Order.id == order_id` without tenant scoping — IDOR | **P1** | `Order.tenant_id == claims['tid']` clause + identical 404 | [reference/auth.md](../skill/reference/auth.md) (IDOR section), [reference/api.md](../skill/reference/api.md) |
| 5 | No throttle on `/auth/login` — credential stuffing | **P1** | `slowapi` 5/min/IP on auth routes; same on `/auth/forgot`, `/auth/signup` | [reference/rate-limit.md](../skill/reference/rate-limit.md) |
| ⁺ | f-string SQL on the email column (found in passing) | **P0** | Parameterized query via SQLAlchemy `select(...).where(User.email == email)` | [reference/injection.md](../skill/reference/injection.md), `no-sql-template-literal` |

Tiers cite the [severity ladder in `SECURITY.md`](../SECURITY.md#severity-ladder). Pre-auth promotes the md5/JWT/SQLi findings to P0 even though only the SQLi is *directly* exploitable from outside without credentials — the md5 weakness becomes catastrophic the moment the DB leaks, and the JWT pin gap lets an attacker forge tokens for any user.

## Follow-ups

```text
/supersecure injection ./acme_svc     # follow up on the f-string SQL across the codebase
/supersecure deps                     # confirm argon2, PyJWT, slowapi versions
/supersecure secrets ./acme_svc       # the in-source 'change-me-in-prod' fallback is gone, but scan
/supersecure threat-model             # auth is the load-bearing surface; bake it into the model
```
