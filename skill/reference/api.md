# API

## What it is

API security covers the bug classes that show up specifically in the API surface — REST and GraphQL — beyond what XSS / CSRF / injection cover for the page surface. The standout API risks: **broken object-level authorization** (BOLA, aka IDOR), **broken function-level authorization** (BFLA: admin endpoints reachable by non-admins), **mass assignment** (the server-side `User.update(req.body)`), **excessive data exposure** (returning the whole model when the UI needs three fields), **lack of rate limiting**, **unrestricted resource consumption** (no pagination, GraphQL query depth bombs).

OWASP's API Security Top 10 (2023) tracks these directly; this doc maps to that.

## How it fails

- **BOLA (API1)**: `GET /api/orders/:id` returns whatever order the caller asks for. Authentication present, authorization missing.
- **BFLA (API5)**: `/admin/users/:id/role` reachable by any authenticated user because the route is registered but the role check is on the UI button, not the route.
- **Mass assignment (API6)**: `User.update(req.body)` accepts `{ "role": "admin" }` even though the form only sent `{ "name": "..." }`.
- **Excessive data exposure (API3)**: `/users/:id` returns the full row including `password_hash`, `two_factor_secret`, `internal_notes`. The client filters in JS; the API responded with everything.
- **Unrestricted resource consumption (API4)**: `GET /search?limit=1000000` returns a million rows; or GraphQL `{ users { posts { comments { author { posts { ... } } } } } }` deeply nested.
- **GraphQL introspection enabled in prod**: attackers map the entire schema.
- **GraphQL batching DoS**: a single HTTP request with 1000 operations.
- **CORS misconfig**: see `reference/cors.md` for `Access-Control-Allow-Credentials: true` with reflected origin (account-takeover-grade).
- **Verbose error responses leaking schema / stack traces / SQL fragments**.
- **No versioning**: a breaking change ships, third-party callers break, get bypassed via a "compat mode" that turns off auth.

## How to detect

- **Static (source review)**:
  - Inventory routes (`grep -RE "router\\.(get|post|put|delete|patch)|@(Get|Post|Put|Delete|Patch)Mapping|@app\\.(get|post|put|delete|patch)"`).
  - For each route returning a resource by id: confirm the handler checks `resource.owner_id === current_user.id` (or RBAC equivalent). The absence is BOLA.
  - For each admin-prefixed route: confirm an `@admin_required` / role guard, not "the link is hidden in the UI."
  - For mass assignment: search for `.update(req.body)`, `.update(request.POST)`, `params.permit!` (Rails), `BeanUtils.copyProperties` (Java), `model.update(**kwargs)` (Django).
  - For excessive data: review serializer / DTO classes — what's actually shipped vs what's in the model.
  - For GraphQL: confirm `introspection: false` in prod and `depthLimit` / `complexityLimit` configured.
- **Live (probe)**:
  - Only after `node skill/scripts/probe-auth.mjs <url>` returns `authorized: true`. Inspect schema and a known endpoint:
    ```bash
    curl -s "$URL/api/openapi.json" | jq '.paths | keys'
    curl -sI "$URL/graphql" -X POST -H "Content-Type: application/json" \
      -d '{"query":"{__schema{queryType{name}}}"}'
    ```
    Introspection returning data in prod is a hardening gap.
  - Don't iterate IDs / fuzz authorization — that's active testing.

## How to fix

Canonical pattern:

1. **Authorization at the route**, not the template / button. Every handler reads who the actor is and what resource they touched; the rule lives in code, on the server.
2. **Allowlist input fields** (DTO / Pydantic model / Strong Parameters). Never spread an arbitrary body into a model.
3. **Allowlist output fields** (serializer / DTO). Default to less.
4. **Pagination is mandatory** on collection endpoints. Cap `limit` (e.g., 100).
5. **GraphQL**: persisted queries in prod (client sends a hash, server has the allowlist); `depthLimit` 7–10; `costAnalysis`; introspection off.
6. **Rate limits** per `reference/rate-limit.md`. Different keys for read vs write endpoints.
7. **Versioning**: explicit (`/v1`, `/v2`); never silently change behavior of an existing path.
8. **Error envelopes** don't leak internal detail (`{ "error": "Not found" }`, not `{ "error": "SELECT ... AT line 17" }`).

### Stack snippets

**Express (BOLA fix + DTO allowlist)**:
```js
app.get('/api/orders/:id', requireAuth, async (req, res) => {
  const order = await Orders.findById(req.params.id);
  if (!order || order.userId !== req.user.id) return res.status(404).end();   // 404 not 403 to avoid enumeration
  res.json(serializeOrder(order));   // serializer drops internal_notes
});

// mass-assignment fix
app.patch('/api/me', requireAuth, async (req, res) => {
  const { name, avatar } = req.body;   // explicit allowlist; req.body.role ignored
  await Users.update(req.user.id, { name, avatar });
  res.json({ ok: true });
});
```

**Next.js (App Router, Route Handler with zod)**:
```ts
import { z } from 'zod';
const PatchMe = z.object({ name: z.string().max(80).optional(), avatar: z.string().url().optional() });
export async function PATCH(req: Request) {
  const session = await auth(); if (!session) return new Response('', { status: 401 });
  const body = PatchMe.parse(await req.json());  // throws on extra keys with .strict()
  await db.user.update({ where: { id: session.userId }, data: body });
  return Response.json({ ok: true });
}
```

**Django (DRF)**:
```python
class OrderSerializer(serializers.ModelSerializer):
    class Meta:
        model = Order
        fields = ['id', 'total', 'status']    # explicit; never fields = '__all__' on a model with sensitive cols

class OrderViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = OrderSerializer
    def get_queryset(self):
        return Order.objects.filter(user=self.request.user)   # row-level scoping fixes BOLA
```

**Flask**:
```python
from marshmallow import Schema, fields, EXCLUDE
class PatchMe(Schema):
    class Meta: unknown = EXCLUDE
    name = fields.Str(validate=Length(max=80))
@app.patch('/api/me')
@login_required
def patch_me():
    data = PatchMe().load(request.json)
    db.session.execute(update(User).where(User.id == current_user.id).values(**data))
    db.session.commit()
    return {'ok': True}
```

**FastAPI**:
```python
class PatchMe(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str | None = Field(None, max_length=80)
@app.patch('/api/me')
async def patch_me(body: PatchMe, user=Depends(current_user)):
    await db.user.update(id=user.id, **body.model_dump(exclude_unset=True))
    return {'ok': True}
# BOLA fix:
@app.get('/api/orders/{order_id}')
async def get_order(order_id: int, user=Depends(current_user)):
    order = await db.orders.get(order_id)
    if not order or order.user_id != user.id:
        raise HTTPException(404)
    return OrderOut.from_orm(order)
```

**Rails**:
```ruby
class OrdersController < ApplicationController
  before_action :authenticate_user!
  def show
    @order = current_user.orders.find(params[:id])    # scoped to current_user; not Order.find
    render json: @order.as_json(only: %i[id total status])
  end
  def update
    current_user.update!(account_params)
    render json: { ok: true }
  end
  private
  def account_params; params.require(:user).permit(:name, :avatar); end   # strong params
end
```

**Spring (`@PreAuthorize` + DTO)**:
```java
@GetMapping("/api/orders/{id}")
@PreAuthorize("isAuthenticated()")
public OrderDto get(@PathVariable Long id, Authentication auth) {
  Order o = orderRepo.findByIdAndUserUsername(id, auth.getName())
                     .orElseThrow(() -> new ResponseStatusException(NOT_FOUND));
  return OrderDto.from(o);
}

// mass-assignment fix:
public record PatchMe(@Size(max=80) String name, @URL String avatar) {}
@PatchMapping("/api/me")
public void patchMe(@Valid @RequestBody PatchMe body, Authentication auth) {
  userService.updateProfile(auth.getName(), body.name(), body.avatar());
}
```

**Go (Gin) BOLA fix**:
```go
r.GET("/api/orders/:id", func(c *gin.Context) {
  userID := c.MustGet("user_id").(int64)
  var o Order
  if err := db.Where("id = ? AND user_id = ?", c.Param("id"), userID).First(&o).Error; err != nil {
    c.AbortWithStatus(404); return
  }
  c.JSON(200, o.ToDTO())
})
```

### GraphQL specifics

```ts
import { createYoga } from 'graphql-yoga';
import depthLimit from 'graphql-depth-limit';
import { createComplexityLimitRule } from 'graphql-validation-complexity';

const yoga = createYoga({
  schema,
  graphiql: process.env.NODE_ENV !== 'production',     // off in prod
  validationRules: [depthLimit(7), createComplexityLimitRule(1000)],
  context: ({ request }) => authenticate(request),
});
```
- Persisted queries (Apollo Persisted Queries / Yoga `usePersistedOperations`) — clients send a hash; only allowlisted ops execute.
- Disable batching unless you need it; if enabled, cap operations-per-request.

## Severity criteria

Cite the [severity ladder](../../SECURITY.md#severity-ladder) by tier name.

- BOLA returning another user's data → **P0** if pre-auth or trivial enumeration; **P1** authenticated with chosen ID.
- BFLA letting a normal user hit admin endpoints → **P0** (privilege escalation).
- Mass assignment that elevates role → **P0**.
- Mass assignment on non-privileged fields → **P1**.
- Excessive data exposure (sensitive fields shipped to client) → **P1** (sensitive PII / credentials → **P0**).
- Missing pagination causing 100k-row response → **P2** DoS / cost.
- GraphQL introspection on in prod with no other risk → **P3** hardening (promotes if combined with BOLA).

## References

- OWASP: [API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- OWASP: [REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- OWASP: [GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- CWE-639: [Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- CWE-915: [Improperly Controlled Modification of Dynamically-Determined Object Attributes](https://cwe.mitre.org/data/definitions/915.html)
- CWE-200: [Exposure of Sensitive Information](https://cwe.mitre.org/data/definitions/200.html)
