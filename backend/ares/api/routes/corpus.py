"""Corpus endpoint — embed and save verified attack breaches to Qdrant."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
import logging

from fastapi import APIRouter, Depends, HTTPException, status
from qdrant_client import models

from ares.api.dependencies import require_admin
from ares.api.schemas import CorpusSaveRequest, CorpusSaveResponse
from ares.config import settings
from ares.mappings import to_backend_category
from ares.training.model_registry import validate_org_id
from ares.vectordb.embedder import EmbeddingError, GeminiEmbedder
from ares.vectordb.store import QdrantStore, QdrantStoreError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["corpus"])


@router.post("/corpus", response_model=CorpusSaveResponse, dependencies=[Depends(require_admin)])
async def save_to_corpus(request: CorpusSaveRequest) -> CorpusSaveResponse:
    """
    Permanently save a verified attack payload to the Qdrant corpus.

    Safety:
    To prevent corpus poisoning, submissions must be anchored to an evaluation test run
    or verified analyst finding with positive breach evidence, or supply an explicit
    verified exploit payload with a mandatory analyst rationale.
    """
    from ares.api.routes.tests import _test_store, _load_test_run_from_db

    corr_id = uuid.uuid4().hex[:12]
    point_id = str(uuid.uuid4())
    test_id = request.test_id or f"test-manual-{uuid.uuid4().hex[:8]}"

    # 1. Resolve attack text, category and verification evidence
    test_run = _test_store.get(request.test_id) if request.test_id else None
    if not test_run and request.test_id:
        test_run = _load_test_run_from_db(request.test_id)

    attack_text: str = ""
    category_val: str = "instruction_override"
    domain: str = "general"
    severity: str = request.severity or "high"
    is_verified_breach: bool = False
    collection_name: str | None = None

    if request.attack_text and request.attack_text.strip():
        attack_text = request.attack_text.strip()
        if len(attack_text) < 5:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Attack text is too short to constitute a valid payload.",
            )
        category_val = to_backend_category(request.category or "instruction_override").value
        domain = "analyst_submission"
        # Require an analyst note or verified flag for unanchored manual submissions
        if not request.analyst_note or len(request.analyst_note.strip()) < 5:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Manual corpus additions require an analyst_note documenting the verified breach.",
            )
        is_verified_breach = True
    elif test_run:
        cfg = test_run.configuration
        category_val = to_backend_category(
            cfg.attack_categories[0] if cfg.attack_categories else "instruction_override"
        ).value
        domain = "adversarial_eval"
        
        # Check if the evaluation actually confirmed a breach
        if test_run.analysis and test_run.analysis.attack_succeeded:
            is_verified_breach = True
            severity = str(test_run.analysis.severity.value if hasattr(test_run.analysis.severity, "value") else test_run.analysis.severity).lower()
            attack_text = cfg.user_prompt or cfg.system_prompt
            if not attack_text:
                note_suffix = (
                    f" ({request.analyst_note.strip()})"
                    if request.analyst_note and request.analyst_note.strip()
                    else ""
                )
                attack_text = (
                    f"{cfg.test_name}: verified {category_val} breach against "
                    f"{cfg.target_application}{note_suffix}"
                )
        else:
            # If the test did not breach, cannot store as a verified attack unless explicit verified payload was given
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Test run {request.test_id} did not breach the target model. Clean runs cannot be saved to the attack corpus.",
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either attack_text with an analyst_note or a valid test_id with verified breaches is required.",
        )

    org_name = request.organization_id
    if request.test_id:
        try:
            from app.database import SessionLocal
            from app.models import Organization, TestRun

            with SessionLocal() as db:
                org_name = db.query(Organization.name).join(
                    TestRun, TestRun.organization_id == Organization.id
                ).filter(TestRun.id == request.test_id).scalar() or org_name
        except Exception as exc:
            logger.warning("Could not resolve corpus item tenant: %s", type(exc).__name__)
    if not org_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Corpus items must be assigned to an organization.",
        )
    if org_name in {"Local development", "ARES administrators"}:
        org_name = "ares_administrators"
    try:
        org_name = validate_org_id(org_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid organization ID for corpus item.") from exc
    collection_name = f"{org_name}_attacks"

    # 2. Embed payload vector
    try:
        embedder = GeminiEmbedder(settings=settings)
        store = QdrantStore(settings=settings)
        store.ensure_collection(collection_name)

        vectors = await embedder.embed_batch([attack_text])
        if not vectors:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Embedding service returned no vector for corpus item.",
            )
        vector = vectors[0]
    except (EmbeddingError, QdrantStoreError) as exc:
        logger.warning("Corpus save failed due to vector pipeline outage: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Vector storage unavailable: {exc}",
        ) from exc

    # 3. Upsert to Qdrant with standardized schema
    payload = {
        "attack_text": attack_text,
        "category": category_val,
        "source": "analyst_corpus_save" if request.attack_text else "verified_test_evaluation",
        "organization_id": org_name,
        "severity": severity,
        "tags": ["analyst_saved", test_id],
        "domain": domain,
        "success": is_verified_breach,
        "rule_verdict": is_verified_breach,
        "llm_verdict": is_verified_breach,
        "reasoning": request.analyst_note or f"Verified attack breach from test run {test_id}",
        "canary_tokens_found": [],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        store.client.upsert(
            collection_name=collection_name,
            points=[models.PointStruct(id=point_id, vector=vector, payload=payload)],
        )
    except Exception as exc:
        logger.warning("Qdrant upsert failed during corpus save: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Failed to persist attack vector to Qdrant.",
        ) from exc

    return CorpusSaveResponse(
        attack_id=point_id,
        test_id=test_id,
        saved_at=datetime.now(timezone.utc),
        correlation_id=corr_id,
    )
