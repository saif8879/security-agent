# Hermes Security v0.1.0 — Setup

Local development uses Docker Compose. The API image sets `WORKDIR=/app` and `PYTHONPATH=/app`, so Python imports resolve as `backend.app.*` and Alembic is invoked with an absolute config path.

## Prerequisites

- Docker Engine with Compose v2
- A copy of the repo at the project root (where `docker-compose.yml` lives)

## 1. Environment

```bash
cp .env.example .env
# Edit .env: set HERMES_API_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD to real secrets
```

Important variables:

| Variable | Purpose |
|---|---|
| `HERMES_API_KEY` | Required on all `/api/v1/*` requests via `X-API-Key` |
| `DATABASE_URL` / `DATABASE_URL_SYNC` | Async / sync Postgres URLs for the `hermes` demo DB |
| `TEST_DATABASE_URL` / `TEST_DATABASE_URL_SYNC` | Same credentials, database `hermes_test` (tests only) |
| `REDIS_URL` | Redis with password (`redis://:…@redis:6379/0`) |

Postgres init creates `hermes_test` only on **first** volume create (`infra/postgres/init-test-db.sql`). If you need to re-run init, remove the volume (`docker compose down -v`) and bring services back up.

## 2. Start services

```bash
docker compose up -d --build
```

This starts `postgres`, `redis`, and `api`. Postgres and Redis have **no host ports** — they are reachable only on the Compose network. The API is bound to `127.0.0.1:8000`.

There is **no bind-mount** of `backend/` into the containers. After changing Python source, requirements, or migrations, rebuild:

```bash
docker compose up -d --build
# or rebuild the test image:
docker compose --profile test build test
```

## 3. Run migrations

Migrations are explicit (not run on API startup):

```bash
docker compose exec api alembic -c /app/backend/alembic.ini upgrade head
```

Upgrade the test database as well (required before the test profile will pass on a fresh volume):

```bash
docker compose run --rm \
  -e DATABASE_URL_SYNC=postgresql+psycopg://hermes:${POSTGRES_PASSWORD}@postgres:5432/hermes_test \
  api alembic -c /app/backend/alembic.ini upgrade head
```

Load `POSTGRES_PASSWORD` from `.env` (or export it) before the second command.

## 4. Health checks

```bash
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/health/database
curl -s http://127.0.0.1:8000/health/redis
```

Expected JSON includes `"status":"healthy"` for each endpoint.

## 5. API key + targets example

Do not `source .env` directly — unquoted values with spaces (e.g. `APP_NAME`) break the shell. Load only the key:

```bash
export HERMES_API_KEY="$(grep -E '^HERMES_API_KEY=' .env | cut -d= -f2-)"

# List targets (empty list on a fresh DB)
curl -s -H "X-API-Key: $HERMES_API_KEY" http://127.0.0.1:8000/api/v1/targets

# Create a target (defaults to the bootstrap project when project_id is omitted)
curl -s -X POST http://127.0.0.1:8000/api/v1/targets \
  -H "X-API-Key: $HERMES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "target_type": "web",
    "identifier": "https://example.com",
    "display_name": "Example site",
    "scope_metadata": {},
    "allow_private_network": false
  }'
```

Without `X-API-Key` (or with a wrong key), `/api/v1/*` returns `401`.

## 6. Tests

Tests run in the `test` Compose profile against `hermes_test` (never the demo `hermes` DB):

```bash
docker compose --profile test run --rm test
```

Ensure `hermes_test` has been migrated (step 3) before running tests.

## 7. Confirm no public DB/Redis ports

```bash
docker compose ps
```

`postgres` and `redis` should show no published host ports. Only `api` should publish `127.0.0.1:8000->8000/tcp`.

## Quick verification checklist

```bash
docker compose down
docker compose up -d --build
docker compose exec api alembic -c /app/backend/alembic.ini upgrade head
# (also upgrade hermes_test if the volume is new — see step 3)
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/health/database
curl -s http://127.0.0.1:8000/health/redis
export HERMES_API_KEY="$(grep -E '^HERMES_API_KEY=' .env | cut -d= -f2-)"
curl -s -H "X-API-Key: $HERMES_API_KEY" http://127.0.0.1:8000/api/v1/targets
docker compose --profile test run --rm test
docker compose ps
```
