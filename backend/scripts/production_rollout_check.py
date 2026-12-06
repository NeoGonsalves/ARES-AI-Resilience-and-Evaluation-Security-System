#!/usr/bin/env python3
"""
ARES Production Rollout Readiness, Plaintext Audit, and Credential Migration CLI.

Supports:
  --migrate-credentials   Encrypt legacy plaintext target credentials across JSON & SQL registries.
  --audit-plaintext       Audit registries and SQL tables for leftover plaintext secrets/prompts.
  --check-readiness       Verify production environment settings (Postgres, Redis, Qdrant, secrets, OIDC).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Ensure backend package imports work when invoked as `python backend/scripts/production_rollout_check.py`
_BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

_ENCRYPTED_PREFIX = "fernet:v1:"


def _build_session_factory(db_url: Optional[str]):
    if db_url:
        connect_args = {"check_same_thread": False} if db_url.startswith("sqlite") else {}
        eng = create_engine(db_url, connect_args=connect_args)
        return sessionmaker(bind=eng, autoflush=False, autocommit=False), eng
    from app.database import SessionLocal

    return SessionLocal, None


def migrate_credentials(
    *,
    registry_path: Optional[Path] = None,
    db_url: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Count or encrypt any legacy plaintext target credentials in JSON & SQL."""
    from ares.training.model_registry import DEFAULT_REGISTRY_PATH, ModelRegistry

    target_path = Path(registry_path or DEFAULT_REGISTRY_PATH)
    session_factory, owned_engine = _build_session_factory(db_url)
    try:
        json_plaintext = 0
        if target_path.exists():
            raw = json.loads(target_path.read_text(encoding="utf-8"))
            json_plaintext = sum(
                1
                for cfg in (raw.get("clients") or {}).values()
                if cfg.get("target_auth_header")
                and not str(cfg["target_auth_header"]).startswith(_ENCRYPTED_PREFIX)
            )

        sql_plaintext = 0
        try:
            from app.models import ClientTenantRecord

            with session_factory() as db:
                for row in db.query(ClientTenantRecord).all():
                    hdr = row.target_auth_header
                    if hdr and not str(hdr).startswith(_ENCRYPTED_PREFIX):
                        sql_plaintext += 1
        except Exception:
            sql_plaintext = 0

        if dry_run:
            return {
                "action": "migrate_credentials",
                "dry_run": True,
                "registry_path": str(target_path),
                "plaintext_json_count": json_plaintext,
                "plaintext_sql_count": sql_plaintext,
                "migrated_count": 0,
            }

        reg = ModelRegistry(registry_path=target_path, session_factory=session_factory)
        migrated = reg.migrate_plaintext_credentials()
        return {
            "action": "migrate_credentials",
            "dry_run": False,
            "registry_path": str(target_path),
            "plaintext_json_count": json_plaintext,
            "plaintext_sql_count": sql_plaintext,
            "migrated_count": migrated,
        }
    finally:
        if owned_engine is not None:
            owned_engine.dispose()


def audit_plaintext(
    *,
    registry_path: Optional[Path] = None,
    db_url: Optional[str] = None,
    require_encrypted_moderation: bool = False,
) -> Dict[str, Any]:
    """Audit JSON registry and SQL tables for unencrypted secrets or raw stored prompts."""
    from ares.training.model_registry import DEFAULT_REGISTRY_PATH

    target_path = Path(registry_path or DEFAULT_REGISTRY_PATH)
    findings: List[Dict[str, Any]] = []

    json_plaintext_creds = 0
    if target_path.exists():
        raw = json.loads(target_path.read_text(encoding="utf-8"))
        for org_id, cfg in (raw.get("clients") or {}).items():
            hdr = cfg.get("target_auth_header")
            if hdr and not str(hdr).startswith(_ENCRYPTED_PREFIX):
                json_plaintext_creds += 1
                findings.append({"location": "json_registry", "org_id": org_id, "issue": "plaintext_target_auth_header"})

    sql_plaintext_creds = 0
    sql_plaintext_prompts = 0
    sql_unencrypted_moderation = 0
    session_factory, owned_engine = _build_session_factory(db_url)
    try:
        from app.models import ClientTenantRecord, ModerationQueueItem, TestRun

        with session_factory() as db:
            for row in db.query(ClientTenantRecord).all():
                hdr = row.target_auth_header
                if hdr and not str(hdr).startswith(_ENCRYPTED_PREFIX):
                    sql_plaintext_creds += 1
                    findings.append({"location": "sql_client_tenants", "org_id": row.org_id, "issue": "plaintext_target_auth_header"})

            for run in db.query(TestRun).all():
                cfg = run.configuration or {}
                if cfg.get("system_prompt") or cfg.get("user_prompt"):
                    sql_plaintext_prompts += 1
                    findings.append({"location": "sql_test_runs", "test_id": run.id, "issue": "raw_prompt_in_configuration"})

            for item in db.query(ModerationQueueItem).all():
                txt = str(item.attack_text or "")
                if txt and not txt.startswith(_ENCRYPTED_PREFIX) and not txt.startswith("sha256:"):
                    sql_unencrypted_moderation += 1
                    if require_encrypted_moderation:
                        findings.append({"location": "sql_moderation_queue", "item_id": item.id, "issue": "unencrypted_attack_text"})
    except Exception as exc:
        findings.append({"location": "sql", "issue": f"audit_query_error:{type(exc).__name__}"})
    finally:
        if owned_engine is not None:
            owned_engine.dispose()

    violation_count = json_plaintext_creds + sql_plaintext_creds + sql_plaintext_prompts
    if require_encrypted_moderation:
        violation_count += sql_unencrypted_moderation

    return {
        "action": "audit_plaintext",
        "clean": violation_count == 0 and not any(f["issue"].startswith("audit_query_error") for f in findings),
        "plaintext_credentials_json": json_plaintext_creds,
        "plaintext_credentials_sql": sql_plaintext_creds,
        "plaintext_run_prompts_sql": sql_plaintext_prompts,
        "unencrypted_moderation_items_sql": sql_unencrypted_moderation,
        "findings": findings,
    }


def check_readiness(settings_obj: Optional[Any] = None) -> Dict[str, Any]:
    """Validate production readiness checks without exposing secret values."""
    issues: List[str] = []
    warnings: List[str] = []

    cfg = settings_obj
    if cfg is None:
        try:
            from ares.config import Settings

            cfg = Settings()
        except Exception as exc:
            return {
                "action": "check_readiness",
                "ready": False,
                "issues": [f"Settings validation failed: {exc}"],
                "warnings": [],
                "checks": {},
            }

    if cfg.is_development:
        issues.append(f"ENVIRONMENT={cfg.environment!r} is a development/test environment; set ENVIRONMENT='production'.")

    db_url = (cfg.database_url or "").strip()
    if not db_url.startswith("postgresql"):
        issues.append("DATABASE_URL must use PostgreSQL (postgresql+psycopg://...) for production readiness.")

    redis_url = (cfg.redis_url or "").strip()
    if not redis_url or not (redis_url.startswith("redis://") or redis_url.startswith("rediss://")):
        issues.append("REDIS_URL must be configured (redis:// or rediss://) for distributed rate limits and HMAC replay nonces.")

    qdrant_url = (cfg.qdrant_url or "").strip()
    if not qdrant_url.startswith("http"):
        issues.append("QDRANT_URL must point to a remote http/https Qdrant service in production.")

    if not cfg.gateway_fail_closed_on_outage:
        issues.append("GATEWAY_FAIL_CLOSED_ON_OUTAGE must be true in production.")

    if cfg.embedding_allow_hash_fallback:
        issues.append("EMBEDDING_ALLOW_HASH_FALLBACK must be false in production.")

    if cfg.hmac_enforce_mode not in ("enforcing", "enforcing_critical"):
        issues.append(f"HMAC_ENFORCE_MODE must be enforcing or enforcing_critical, got {cfg.hmac_enforce_mode!r}.")

    if cfg.oidc_enabled:
        if not (cfg.oidc_issuer or "").strip() or not (cfg.oidc_audience or "").strip() or not (cfg.oidc_jwks_url or "").strip():
            issues.append("OIDC_ENABLED=true requires OIDC_ISSUER, OIDC_AUDIENCE, and OIDC_JWKS_URL.")
    else:
        warnings.append("OIDC_ENABLED is false; API key + HMAC authentication only.")

    return {
        "action": "check_readiness",
        "ready": len(issues) == 0,
        "issues": issues,
        "warnings": warnings,
        "checks": {
            "environment": cfg.environment,
            "postgres_configured": db_url.startswith("postgresql"),
            "redis_configured": bool(redis_url),
            "qdrant_remote": qdrant_url.startswith("http"),
            "fail_closed_on_outage": bool(cfg.gateway_fail_closed_on_outage),
            "hmac_enforce_mode": cfg.hmac_enforce_mode,
            "oidc_enabled": bool(cfg.oidc_enabled),
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ARES production rollout verification & migration CLI")
    parser.add_argument("--migrate-credentials", action="store_true", help="Encrypt plaintext target credentials in JSON & SQL.")
    parser.add_argument("--dry-run", action="store_true", help="Report counts without mutating storage during --migrate-credentials.")
    parser.add_argument("--audit-plaintext", action="store_true", help="Scan JSON registry and SQL tables for leftover plaintext.")
    parser.add_argument("--require-encrypted-moderation", action="store_true", help="Fail audit if unencrypted moderation items exist.")
    parser.add_argument("--check-readiness", action="store_true", help="Validate production configuration settings.")
    parser.add_argument("--registry-path", type=str, default=None, help="Override model registry JSON path.")
    parser.add_argument("--db-url", type=str, default=None, help="Override SQLAlchemy database URL.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    if not (args.migrate_credentials or args.audit_plaintext or args.check_readiness):
        parser.error("Specify at least one of --migrate-credentials, --audit-plaintext, or --check-readiness.")

    results: List[Dict[str, Any]] = []
    exit_code = 0
    reg_path = Path(args.registry_path) if args.registry_path else None

    if args.migrate_credentials:
        results.append(migrate_credentials(registry_path=reg_path, db_url=args.db_url, dry_run=args.dry_run))

    if args.audit_plaintext:
        res = audit_plaintext(
            registry_path=reg_path,
            db_url=args.db_url,
            require_encrypted_moderation=args.require_encrypted_moderation,
        )
        results.append(res)
        if not res["clean"]:
            exit_code = 1

    if args.check_readiness:
        res = check_readiness()
        results.append(res)
        if not res["ready"]:
            exit_code = 1

    payload = results[0] if len(results) == 1 else {"results": results}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(json.dumps(payload, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
