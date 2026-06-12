# Crypto

## What it is

Crypto is the set of primitives — hash functions, KDFs, symmetric/asymmetric ciphers, MACs, signature schemes, randomness sources — that produce specific security properties (integrity, confidentiality, authenticity). It is the area of security where **doing it yourself is dangerous and almost never necessary**. Modern stacks ship vetted libraries; the right work is choosing the right primitive and configuring it correctly, not implementing one.

**Absolute rule**: never roll your own crypto. Every hand-rolled JWT verifier, HMAC compare, encryption-with-MAC-bolted-on, or "fast hash" function for passwords becomes a vuln. The "encrypt then MAC vs MAC then encrypt" debate, IV reuse, padding oracle attacks, and timing leaks have buried better engineers than us.

## How it fails

- **MD5/SHA-1 for passwords**: a single GPU brute-forces an 8-char SHA-1 password hash in minutes. Ban-list `no-md5-password`.
- **`Math.random()` for tokens**: 4 outputs reveal the internal state of the JS PRNG (Mersenne Twister); attacker predicts all subsequent tokens. Ban-list `no-math-random-for-secrets`.
- **`crypto.createCipher`** (Node, deprecated): uses MD5-based key derivation from a password; trivially attacked. Ban-list `no-createcipher-deprecated`.
- **AES-ECB**: identical plaintext blocks → identical ciphertext blocks. The "ECB penguin" image leaks structure. Ban-list `no-ecb-mode`.
- **Constant-time mistake**: `if (token === expected)` short-circuits as soon as the first byte differs; over many requests an attacker recovers the token byte-by-byte. Ban-list `no-string-equality-on-secret`.
- **Static IV / nonce reuse**: AES-GCM with a reused nonce on two messages leaks the key in many attack models. Always use a CSPRNG IV.
- **No KDF on encryption key**: encrypting with `key = "myappkey"` is a wide-open key recovery; derive from a high-entropy secret with HKDF or PBKDF2.
- **Mixing modes/primitives**: signing with HMAC-MD5, "encrypting" with XOR, building a MAC by hashing `key || message` (length-extension attacks).

## How to detect

- **Static (source review)**:
  - `node skill/scripts/ban-check.mjs <dir>` — flags MD5/SHA-1-for-password, `Math.random` for security tokens, `createCipher` (deprecated Node), AES-ECB, JWT `alg: none`, `==` compare on secrets.
  - Grep for hand-rolled JWT: `grep -RE "split\\('\\.'\\).*base64|base64.*split\\('\\.'\\)"`.
  - Grep for static keys: `grep -RE "key\\s*=\\s*['\"][0-9a-f]{16,}['\"]|secret\\s*=\\s*['\"][^'\"]{8,40}['\"]"`.
- **Live (probe)**: TLS-only. See `reference/tls.md`. Hash/random/cipher-mode checks are static.

## How to fix

### Allowed libraries per stack

Pick from these. Never wrap primitives yourself.

| Stack | Password hashing | Symmetric encryption | Random | JWT / signing |
|---|---|---|---|---|
| Node | `argon2`, `bcrypt`, `scrypt` (`node:crypto`) | `node:crypto` `createCipheriv` AES-256-GCM | `crypto.randomBytes`, `crypto.randomUUID` | `jose` (preferred), `jsonwebtoken` with strict `algorithms:` |
| Python | `argon2-cffi`, `bcrypt`, `passlib` | `cryptography` (Fernet for symmetric; AESGCM for raw) | `secrets` module | `pyjwt` with explicit `algorithms=` |
| Ruby | `bcrypt` gem, `argon2-kdf` | `OpenSSL::Cipher` AES-256-GCM | `SecureRandom` | `ruby-jwt` with explicit `algorithm:` |
| Java | `Argon2` (`de.mkammerer:argon2-jvm`), `BCrypt` | `javax.crypto.Cipher` AES-GCM | `SecureRandom` | `nimbus-jose-jwt`, `jjwt` |
| Go | `golang.org/x/crypto/argon2`, `bcrypt` | `crypto/aes`+`crypto/cipher` AES-GCM | `crypto/rand` | `golang-jwt/jwt/v5` with explicit method |
| .NET | `Microsoft.AspNetCore.Identity` `PasswordHasher`, `Konscious.Security.Cryptography.Argon2` | `System.Security.Cryptography.AesGcm` | `RandomNumberGenerator.GetBytes` | `Microsoft.IdentityModel.Tokens` |

### Stack snippets

**Express (`argon2` for passwords; `node:crypto` for symmetric + random)**:
```js
import argon2 from 'argon2';
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';

// password hashing
const hash = await argon2.hash(password, { type: argon2.argon2id });   // store hash; never the password
const ok   = await argon2.verify(hash, password);

// symmetric encryption (AES-256-GCM)
function enc(plain, key) {                // key: 32 random bytes from a KMS/HKDF
  const iv  = randomBytes(12);
  const c   = createCipheriv('aes-256-gcm', key, iv);
  const ct  = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return { iv, ct, tag: c.getAuthTag() };
}

// constant-time compare
const equal = timingSafeEqual(Buffer.from(a), Buffer.from(b));   // throws if lengths differ
```

**Next.js**: same as Express; for client-visible random IDs use `crypto.randomUUID()`.

**Django**:
```python
# settings.py
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',
    'django.contrib.auth.hashers.BCryptSHA256PasswordHasher',
]

# any module
import secrets
from hmac import compare_digest
token = secrets.token_urlsafe(32)
ok = compare_digest(presented, expected)

# symmetric: prefer Fernet (cryptography lib) for app-level secrets
from cryptography.fernet import Fernet
f = Fernet(key)             # key = Fernet.generate_key(); store in env / KMS
ct = f.encrypt(b'secret')
pt = f.decrypt(ct)
```

**Flask / FastAPI**: same Python pattern as Django. Use `argon2-cffi` directly if you're not on Django's hashers.
```python
from argon2 import PasswordHasher
ph = PasswordHasher()
h  = ph.hash(password)
ph.verify(h, password)      # raises VerifyMismatchError on bad password
```

**Rails**:
```ruby
# Gemfile: gem 'bcrypt'
class User < ApplicationRecord
  has_secure_password
end
require 'securerandom'
SecureRandom.urlsafe_base64(32)              # token
ActiveSupport::SecurityUtils.secure_compare(a, b)  # constant-time
```

**Spring (BCrypt; Argon2 if available)**:
```java
@Bean PasswordEncoder pwEncoder() { return new BCryptPasswordEncoder(12); }
SecureRandom rng = new SecureRandom();
byte[] token = new byte[32]; rng.nextBytes(token);
// constant-time compare
MessageDigest.isEqual(aBytes, bBytes);
```

**Static sites**: N/A.

### JWT specifics (cross-link)

See `reference/jwt.md` for the full JWT story. The crypto-relevant rules:
- Always pass `algorithms: ['RS256']` (or whichever you signed with). Never accept `alg: none`. Ban-list `no-jwt-none-alg`, `no-jwt-verify-without-algorithms`.

### Randomness

- Tokens, session IDs, password-reset codes, MFA seeds, CSRF tokens, OAuth state — all must come from a CSPRNG: `crypto.randomBytes`, `crypto.randomUUID`, `secrets.token_*`, `SecureRandom`, `RAND_bytes`.
- UUIDv4 is fine for IDs but not for capability tokens (only 122 random bits); for capabilities use ≥256-bit random.
- Reset/OTP codes: 6-digit numeric is fine **only if rate-limited and short-TTL'd** (see `reference/rate-limit.md`).

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- Hardcoded production key / cert / signing material in source → **P0**.
- `Math.random()` for any security-relevant token (session, reset, MFA, CSRF) → **P1**.
- MD5/SHA-1 used for password hashing → **P1**.
- ECB mode on user data → **P1** (depending on plaintext sensitivity, can be **P0**).
- AES-CBC without HMAC / unauthenticated mode → **P1** (padding oracle territory).
- Reused IV/nonce with AES-GCM → **P0** (key recovery).
- `==` on secret comparison (timing leak) without observed exploitation → **P2**.
- Outdated KDF cost factor (bcrypt < 10 rounds, Argon2 below memory threshold) → **P3** hardening.

## References

- OWASP: [Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- OWASP: [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- NIST SP 800-63B (Authenticator Lifecycle, password hashing guidance)
- NIST SP 800-90A (DRBG / randomness)
- CWE-327: [Use of a Broken or Risky Cryptographic Algorithm](https://cwe.mitre.org/data/definitions/327.html)
- CWE-338: [Use of Cryptographically Weak Pseudo-Random Number Generator](https://cwe.mitre.org/data/definitions/338.html)
