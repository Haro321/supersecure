# Privacy

## What it is

Privacy here means: what personal data does the system collect, where does it live, who can read it, and what laws apply. The skill **doesn't** certify compliance — it surfaces signals and points at the right controls. The three regulators that come up most in web work:

- **GDPR** (EU, plus UK GDPR) — any EU resident's personal data. Lawful basis, data subject rights (access, deletion, portability), 72-hour breach notification.
- **PCI DSS** — credit card PANs. The hardest path is to **stop processing them**: tokenize at the payment processor (Stripe Checkout, Adyen Drop-in) so card data never touches your server.
- **HIPAA** (US health) — Protected Health Information (PHI). Business Associate Agreements, audit logs, encryption at rest and in transit.

CCPA / CPRA (California), LGPD (Brazil), PIPL (China), PIPEDA (Canada), HRRPA (Quebec) follow the same general shape; the GDPR controls satisfy most of them. Sector-specific (GLBA, FERPA, SOX) is out of scope here.

## How it fails

- **Collect more than needed**: storing DOB for "account age check" when a yes/no age-over-13 flag would do. The smallest field set is the cheapest field set to defend.
- **Retain indefinitely**: a 2018 dataset still online is still in scope of every breach. Delete by policy.
- **Cross-border transfer without basis**: copying EU data to a US bucket without Standard Contractual Clauses / Adequacy.
- **Subject rights ignored**: a delete request comes in; the data persists in DB replicas, analytics warehouses, backups, third-party SaaS, and CI fixtures. The compliance story is "delete from all of them or explain the legal basis to keep."
- **Tracking without consent banner**: GDPR/ePrivacy requires opt-in for non-essential cookies. A cookie banner that loads Google Analytics on `pageLoad` regardless of consent is a regulator finding.
- **PII in logs**: see `reference/logging.md`. Logged PII is in scope just like DB-stored PII.
- **PCI: card data through your servers**: even if you immediately POST it to Stripe, your server is now in PCI scope. Use Stripe Elements / hosted Checkout so the PAN never reaches your origin.
- **Data exports without authorization checks**: a `/admin/export` returns the whole user table when called by a regular user (IDOR + privacy compromise). See `reference/auth.md`.
- **Vendor leaking your data**: any third-party JS on your site can read what the user types into your forms. Audit and minimize.

## How to detect

- **Static (source review)**:
  - Inventory PII fields: search models for `ssn|tax_id|date_of_birth|dob|email|phone|address|passport|national_id|credit_card|card_number|iban`.
  - Look for consent gating around analytics scripts: search for `gtag|analytics|posthog|amplitude|mixpanel` and confirm the loader is conditional on consent.
  - Grep for backup/export endpoints: `grep -RE "/export|/download|to_csv|to_xlsx|backup|dump"`.
  - Confirm `delete_user` / `right_to_be_forgotten` flow exists if you have EU users.
  - Confirm `.supersecure/threatmodel.md` exists and includes a data-flow diagram (PII boundaries).
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Inspect cookie banner & loaded third parties:
    ```bash
    curl -s "$URL" | grep -E "<script[^>]+(google-analytics|googletagmanager|posthog|mixpanel|amplitude|hotjar|fullstory|segment)"
    ```
  - Confirm `Set-Cookie` flags on session cookies: see `reference/cookies.md`.

## How to fix

Canonical pattern:

1. **Minimize**: collect only what the feature needs. "Just in case" data is liability without value.
2. **Classify**: tag every PII field with sensitivity (`public | internal | pii | sensitive-pii | regulated-pci | regulated-hipaa`). Different controls per tier.
3. **Encrypt at rest** for sensitive-PII and above: column-level encryption (with KMS-backed keys) or application-layer encryption before insert.
4. **Encrypt in transit**: TLS everywhere; see `reference/tls.md`.
5. **Access control**: principle of least privilege. Admin queries on PII are audit-logged (see `reference/logging.md`).
6. **Retention**: every field has a TTL. A scheduled job deletes/anonymizes past that.
7. **Subject rights**: documented runbook for access / portability / deletion requests; 30-day SLA.
8. **Vendor inventory**: every third-party processor named in a `vendors.md` with DPA reference and data categories.
9. **PCI**: payment forms use hosted fields. Never log card data. Never store PAN; CVV is forbidden to store.

### Stack snippets

**Express (cookie consent gate before loading analytics)**:
```js
// server: serve the analytics tag only after consent is set
app.get('/', (req, res) => {
  const consent = req.cookies.consent === 'all';
  res.render('home', { loadAnalytics: consent });
});
```
```html
<!-- template: -->
{{#if loadAnalytics}}<script src="https://www.googletagmanager.com/..."></script>{{/if}}
```

**Next.js** (App Router):
```tsx
// app/components/AnalyticsGate.tsx
'use client';
import Script from 'next/script';
import { useConsent } from '@/lib/consent';
export function AnalyticsGate() {
  const consent = useConsent();
  if (!consent.analytics) return null;
  return <Script src="https://www.googletagmanager.com/..." strategy="afterInteractive" />;
}
```

**Django**:
```python
# Field-level encryption via django-encrypted-model-fields or app-layer:
from cryptography.fernet import Fernet
F = Fernet(os.environ['PII_KEY'])  # rotate annually; key in KMS
class User(models.Model):
    email = models.EmailField()
    ssn_encrypted = models.BinaryField()
    @property
    def ssn(self): return F.decrypt(self.ssn_encrypted).decode()
# DSR endpoints:
@login_required
def my_data(request): return JsonResponse(user_data_dict(request.user))
@login_required
def delete_my_account(request):
    anonymize_then_delete(request.user)  # cascade + tombstone
```

**Flask / FastAPI**: same pattern — `cryptography.fernet` for field encryption; explicit DSR endpoints.

**Rails (Active Record encryption)**:
```ruby
# config/initializers/active_record_encryption.rb (Rails 7+):
# Set up keys via rails credentials:edit
class User < ApplicationRecord
  encrypts :ssn, deterministic: false
  encrypts :email, deterministic: true   # deterministic for lookups
end
```

**Spring**: column-level encryption via JPA `AttributeConverter` backed by KMS. Don't roll AES yourself; use Spring Vault or AWS Encryption SDK.

**Static sites**: load analytics conditionally on consent (Cloudflare Pages + Functions, Netlify Edge Function, Vercel Edge Middleware).

### PCI: don't be in scope

```html
<!-- Stripe Elements: card field renders inside Stripe's iframe; PAN never touches your origin. -->
<form id="pay"><div id="card-element"></div></form>
<script>
  const stripe = Stripe('pk_live_xxx');                          // publishable key only
  const card = stripe.elements().create('card'); card.mount('#card-element');
  document.getElementById('pay').addEventListener('submit', async (e) => {
    e.preventDefault();
    const { token, error } = await stripe.createToken(card);     // PAN -> token at the edge
    await fetch('/charge', { method: 'POST', body: JSON.stringify({ token: token.id }) });
  });
</script>
```
Your server only sees `tok_xxx`. The Stripe-hosted iframe puts you in **SAQ A** (the cheapest PCI level).

### HIPAA: the short version

- Sign a BAA with every processor that touches PHI (AWS, GCP, Azure all sign BAAs; many SaaS don't).
- Encrypt PHI at rest (KMS) and in transit (TLS 1.2+).
- Audit log every PHI access; retain six years.
- Workforce access on a need-to-know basis with MFA.
- Breach notification within 60 days.
- Have an incident response plan (see `reference/incident.md`).

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- PII exposed without auth (public S3 bucket, scrape-able endpoint) → **P0**.
- PCI card data flowing through your server when it should be tokenized → **P0** (PCI scope expansion).
- No subject-rights pipeline for EU users, no DPO contact in privacy policy → **P1** (regulator-actionable).
- Analytics tag loading before consent in an EU/UK context → **P2** (regulator finding; often a fine).
- PII in logs, sink is access-controlled but searchable → **P1**.
- Retention exceeds policy by a year → **P3** privacy hygiene.

## References

- GDPR text: <https://gdpr-info.eu/>
- EDPB guidance: <https://edpb.europa.eu/our-work-tools/general-guidance/guidelines-recommendations-best-practices_en>
- PCI DSS v4.0: <https://www.pcisecuritystandards.org/document_library/>
- HHS HIPAA guidance: <https://www.hhs.gov/hipaa/for-professionals/security/index.html>
- OWASP: [User Privacy Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
- CWE-200 / CWE-359 (information exposure / personal info)
