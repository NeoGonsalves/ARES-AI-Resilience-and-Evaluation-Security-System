# ARES Production Rollout Runbook

This runbook documents the operational cutover steps required after deploying the hardened ARES codebase.

## 1. Required Managed Infrastructure & Secrets

Provision managed **PostgreSQL 16+**, **Redis 7+**, and **Qdrant Cloud / server**, then configure non-default secrets (do **not** reuse values from `.env.example`):

- `ENVIRONMENT=production`
- `DATABASE_URL=postgresql+psycopg://<user>:<password>@<host>:5432/<dbname>`
- `REDIS_URL=rediss://:<password>@<host>:6379/0` (required for distributed rate limiting and atomic `SET NX EX` HMAC nonces)
- `QDRANT_URL=https://<cluster>.qdrant.io` and `QDRANT_API_KEY`
- `ARES_AUTH_ENABLED=true` and `ALLOW_DEV_IDENTITY=false`
- `ARES_API_KEY`, `HMAC_SECRET`, `PROMPT_FINGERPRINT_SECRET` (>= 24 random chars each)
- `EXECUTION_PAYLOAD_ENCRYPTION_KEY` (valid Fernet key generated via `Fernet.generate_key()`)
- `GATEWAY_CANARY_TOKEN` (unique random token, never `CANARY_ARES_SECRET_42`)
- `GATEWAY_FAIL_CLOSED_ON_OUTAGE=true`
- `EMBEDDING_ALLOW_HASH_FALLBACK=false`
- `HMAC_ENFORCE_MODE=enforcing_critical`

### Optional OIDC / SSO Federation

Set:
- `OIDC_ENABLED=true`
- `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL`
- `OIDC_ALGORITHMS=RS256,ES256`
- `OIDC_ROLE_CLAIM=roles`, `OIDC_ADMIN_ROLE=ares_admin`, `OIDC_ORG_CLAIM=org_id`

`OidcVerifier` (`backend/ares/security/oidc.py`) verifies JWKS `RS256`/`ES256`/`HS256` signatures using `cryptography` and maps claims strictly before issuing an admin or tenant context.

## 2. Database Migrations

Run Alembic migrations against the production PostgreSQL database before starting API or worker replicas:

```bash
cd backend
alembic upgrade head
```

Head revision is `20261206_0009` (`20261206_0008` adds the PostgreSQL `cancel_requested` enum state; `20261206_0009` adds worker lease columns and `gateway_decisions`, `security_incidents`, `audit_outbox_events`, and `model_artifacts`).

## 3. Existing Data Migration, Plaintext Audit & Credential Rotation

Before opening production traffic, encrypt any legacy plaintext `target_auth_header` values, verify readiness, and audit SQL/JSON stores:

```bash
# 1. Dry-run credential migration count
python backend/scripts/production_rollout_check.py --migrate-credentials --dry-run --json

# 2. Encrypt legacy plaintext target credentials at rest (Fernet)
python backend/scripts/production_rollout_check.py --migrate-credentials --json

# 3. Audit JSON registry and SQL tables for leftover plaintext secrets or run prompts
python backend/scripts/production_rollout_check.py --audit-plaintext --json

# 4. Validate production readiness flags (Postgres, Redis, remote Qdrant, fail-closed, OIDC)
python backend/scripts/production_rollout_check.py --check-readiness --json
```

If any deployed environment previously stored plaintext credentials, raw prompts in logs/SQL, or default canary tokens, rotate:
- All client target auth headers (`target_auth_header`) and tenant API keys (`ARES_TENANT_API_KEYS`)
- `ARES_API_KEY`, `HMAC_SECRET`, `EXECUTION_PAYLOAD_ENCRYPTION_KEY`, `PROMPT_FINGERPRINT_SECRET`, and `GATEWAY_CANARY_TOKEN`

## 4. Live-Service Integration & Benchmark Validation

Offline unit tests and offline CI exclude live network tests via `-m "not integration"`. After provisioning live PostgreSQL, Redis, Qdrant, LLM keys, or GPU LoRA serving:

```bash
# Run the 5 live integration tests (live Qdrant Cloud / Gemini / Groq / Attacker)
cd backend
pytest -m integration -v

# Run full authenticated end-to-end live contract smoke test
python scripts/ci_live_smoke_test.py

# Run reproducible three-score + challenge-slice benchmark (output in evaluation/reports/)
python scripts/run_security_benchmark.py
```
