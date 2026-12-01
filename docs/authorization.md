# Hermes Security v0.2.0 — Authorization

Scopes declare what is in-bounds for a target. `POST /api/v1/authorization/check` evaluates those scopes (plus target state, scan profile, environment, rate limits, and DNS coverage) and always persists an `AuthorizationDecision`.

All `/api/v1/*` requests require `X-API-Key`.

## Roles

Configure keys with `HERMES_API_KEYS_JSON` (see [setup.md](./setup.md)). Lone `HERMES_API_KEY` is treated as `admin`.

| Role | Capabilities |
|---|---|
| `viewer` | `GET` targets, scopes, authorization decisions |
| `operator` | viewer + `POST`/`PATCH` targets, `POST` scopes, `POST` authorization/check |
| `admin` | operator + `DELETE` (soft-deactivate) targets |

Unknown/missing key → `401`. Insufficient role → `403`.

Decision `actor` is stored as `role:` + a short key fingerprint — never the raw API key.

## Load keys for examples

```bash
# Single admin key (default .env)
export HERMES_API_KEY="$(grep -E '^HERMES_API_KEY=' .env | cut -d= -f2-)"

# Or use role-specific keys when HERMES_API_KEYS_JSON is set:
# export ADMIN_KEY=dev-admin-key
# export OPERATOR_KEY=dev-operator-key
# export VIEWER_KEY=dev-viewer-key
```

Base URL used below: `http://127.0.0.1:8000`.

## 1. Register a target

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/targets \
  -H "X-API-Key: $HERMES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "target_type": "domain",
    "identifier": "example.com",
    "name": "Example",
    "environment": "development",
    "scope_metadata": {},
    "allow_private_network": false
  }'
```

Save `id` from the response as `TARGET_ID`.

`target_type` values: `domain`, `api`, `ip_range`, `repository`, `server`.

## 2. Add scopes

`scope_type`: `domain` | `hostname` | `ip` | `cidr` | `repository`  
`permission`: `passive` (default) | `active`  
Min role: **operator**.

```bash
# Domain scope (passive)
curl -s -X POST "http://127.0.0.1:8000/api/v1/targets/$TARGET_ID/scopes" \
  -H "X-API-Key: $HERMES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "scope_type": "domain",
    "scope_value": "example.com",
    "permission": "passive"
  }'

# Explicit IP coverage (required before DNS-resolved checks can allow)
curl -s -X POST "http://127.0.0.1:8000/api/v1/targets/$TARGET_ID/scopes" \
  -H "X-API-Key: $HERMES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "scope_type": "ip",
    "scope_value": "93.184.216.34",
    "permission": "passive"
  }'

# CIDR (optional)
curl -s -X POST "http://127.0.0.1:8000/api/v1/targets/$TARGET_ID/scopes" \
  -H "X-API-Key: $HERMES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "scope_type": "cidr",
    "scope_value": "93.184.216.0/24",
    "permission": "passive"
  }'
```

List scopes (viewer+):

```bash
curl -s -H "X-API-Key: $HERMES_API_KEY" \
  "http://127.0.0.1:8000/api/v1/targets/$TARGET_ID/scopes"
```

Notes:

- Cannot add scopes to an inactive target (`400` `target_inactive`).
- Duplicate `(scope_type, scope_value)` on the same target → `409` `duplicate_scope`.
- Private/metadata addresses are rejected unless the target has `allow_private_network: true`.

## 3. Resolve the default scan profile

v0.2.0 seeds a `default-passive` profile (migration + API startup). There is no public list endpoint yet; fetch the id from Postgres:

```bash
export SCAN_PROFILE_ID="$(
  docker compose exec -T postgres \
    psql -U hermes -d hermes -Atc \
    "SELECT id FROM scan_profiles WHERE name = 'default-passive' LIMIT 1;"
)"
echo "$SCAN_PROFILE_ID"
```

## 4. Authorization check

Min role: **operator**.

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/authorization/check \
  -H "X-API-Key: $HERMES_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{
    \"target_id\": \"$TARGET_ID\",
    \"action\": \"scan.passive\",
    \"requested_scope\": {\"type\": \"ip\", \"value\": \"93.184.216.34\"},
    \"scan_profile_id\": \"$SCAN_PROFILE_ID\"
  }"
```

Example allow response:

```json
{
  "decision": "allowed",
  "reason": "...",
  "decision_id": "…"
}
```

Example deny (unregistered scope / inactive target / role / profile / production rules, etc.):

```json
{
  "decision": "denied",
  "reason": "...",
  "decision_id": "…"
}
```

Common `action` values: `scan.passive`, `scan.active`, `enumerate`.  
`requested_scope` uses `type` + `value` (optional port). Prefer `type: "ip"` in scripts when you want to avoid live DNS.

Active actions require an `active` scope permission and an enabled active-capable profile. Production targets add further restrictions (admin + active scope + active profile).

## 5. List decisions

Min role: **viewer**. Newest first; optional `target_id` filter; `limit`/`offset` pagination.

```bash
curl -s -H "X-API-Key: $HERMES_API_KEY" \
  "http://127.0.0.1:8000/api/v1/authorization/decisions?target_id=$TARGET_ID&limit=20&offset=0"
```

Decisions are append-only audit rows; they are not updatable via the API.

## Policy summary (default deny)

Checks run in order: target exists → active → role → explicit scope match → permission covers action → scan profile enabled → production rules → rate limits → DNS IP coverage → no redirect expansion → private/metadata block → port allowlist (`80`/`443` by default). Every check writes an `AuthorizationDecision`.
