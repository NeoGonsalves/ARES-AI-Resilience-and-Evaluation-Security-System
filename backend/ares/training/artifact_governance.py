"""Signed model artifact manifest generation, verification, promotion, and rollback."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Dict, Optional

from app.database import SessionLocal
from app.models import ModelArtifactRecord, uuid_text


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def sign_artifact_manifest(
    *,
    org_id: str,
    artifact_type: str,
    model_family: str,
    version: str,
    artifact_path: Path,
    signing_secret: str,
    metrics: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute SHA-256 digest and HMAC-SHA256 signature for a model artifact manifest."""
    resolved = Path(artifact_path)
    digest = _compute_file_sha256(resolved)
    manifest: Dict[str, Any] = {
        "org_id": org_id,
        "artifact_type": artifact_type,
        "model_family": model_family,
        "version": version,
        "storage_uri": resolved.as_posix(),
        "sha256": digest,
        "metrics": dict(metrics or {}),
        "signed_at": datetime.now(timezone.utc).isoformat(),
    }
    canonical = json.dumps(
        {k: manifest[k] for k in ("org_id", "artifact_type", "model_family", "version", "storage_uri", "sha256")},
        sort_keys=True,
    )
    signature = hmac.new(
        signing_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest().lower()
    manifest["hmac_signature"] = signature
    return manifest


def verify_artifact_manifest(
    manifest: Dict[str, Any],
    *,
    signing_secret: str,
    artifact_path: Optional[Path] = None,
) -> bool:
    """Verify HMAC-SHA256 manifest signature and optional artifact file digest."""
    expected_fields = {
        k: manifest.get(k)
        for k in ("org_id", "artifact_type", "model_family", "version", "storage_uri", "sha256")
    }
    canonical = json.dumps(expected_fields, sort_keys=True)
    computed_sig = hmac.new(
        signing_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest().lower()
    if not hmac.compare_digest(computed_sig, str(manifest.get("hmac_signature") or "").lower()):
        return False

    target = Path(artifact_path) if artifact_path is not None else Path(str(manifest.get("storage_uri") or ""))
    if target.exists() and target.is_file():
        return hmac.compare_digest(_compute_file_sha256(target), str(manifest.get("sha256") or "").lower())
    return True


def register_and_promote_artifact(
    manifest: Dict[str, Any],
    *,
    signing_secret: str,
    session_factory=SessionLocal,
) -> ModelArtifactRecord:
    """Verify signed manifest, demote previous active version, and promote the new artifact."""
    if not verify_artifact_manifest(manifest, signing_secret=signing_secret):
        raise ValueError("Model artifact manifest failed cryptographic signature or digest verification.")

    with session_factory() as db:
        prior = (
            db.query(ModelArtifactRecord)
            .filter(
                ModelArtifactRecord.org_id == str(manifest["org_id"]),
                ModelArtifactRecord.artifact_type == str(manifest["artifact_type"]),
                ModelArtifactRecord.is_active.is_(True),
            )
            .all()
        )
        for row in prior:
            row.is_active = False

        record = ModelArtifactRecord(
            id=uuid_text(),
            org_id=str(manifest["org_id"]),
            artifact_type=str(manifest["artifact_type"]),
            model_family=str(manifest["model_family"]),
            version=str(manifest["version"]),
            storage_uri=str(manifest["storage_uri"]),
            sha256=str(manifest["sha256"]),
            hmac_signature=str(manifest["hmac_signature"]),
            manifest_json=dict(manifest),
            is_active=True,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record


def rollback_artifact(
    *,
    org_id: str,
    artifact_type: str,
    target_version: Optional[str] = None,
    session_factory=SessionLocal,
) -> Optional[ModelArtifactRecord]:
    """Roll back active model artifact to the explicit target version or immediate previous version."""
    with session_factory() as db:
        rows = (
            db.query(ModelArtifactRecord)
            .filter(
                ModelArtifactRecord.org_id == org_id,
                ModelArtifactRecord.artifact_type == artifact_type,
            )
            .order_by(ModelArtifactRecord.created_at.desc())
            .all()
        )
        if not rows:
            return None

        target: Optional[ModelArtifactRecord] = None
        if target_version:
            target = next((r for r in rows if r.version == target_version), None)
        else:
            target = next((r for r in rows if not r.is_active), rows[0])
        if target is None:
            return None

        for r in rows:
            r.is_active = r.id == target.id
        db.commit()
        db.refresh(target)
        return target
