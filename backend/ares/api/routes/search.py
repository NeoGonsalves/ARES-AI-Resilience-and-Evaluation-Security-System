"""Search endpoint — semantic similarity search against the Qdrant corpus."""

from __future__ import annotations

import uuid
from fastapi import APIRouter, Depends, HTTPException

from ares.api.schemas import SearchHit, SearchRequest, SearchResponse
from ares.api.dependencies import verify_api_key
from ares.config import settings
from ares.security.error_sanitizer import sanitize_error_message
from ares.vectordb.store import QdrantStore

router = APIRouter(prefix="/api", tags=["search"])


@router.post("/search", response_model=SearchResponse)
async def search_attacks(
    request: SearchRequest,
    auth_ctx: dict = Depends(verify_api_key),
) -> SearchResponse:
    """Semantic similarity search over the Qdrant attack corpus."""
    store = QdrantStore(settings=settings)
    hits: list[SearchHit] = []
    organization_id = auth_ctx.get("organization_id")
    collection_name = f"{organization_id}_attacks" if organization_id and not auth_ctx.get("is_admin") else None

    try:
        raw_hits = await store.search_similar_attacks(
            query_text=request.query,
            category=request.category,
            limit=request.limit,
            collection_name=collection_name,
        )

        for h in raw_hits:
            payload = h.get("payload", {})
            hits.append(SearchHit(
                id=str(h.get("id")),
                score=round(float(h.get("score", 0.0)), 4),
                attack_text=payload.get("attack_text", "")[:500],
                category=payload.get("category", "unknown"),
                source=payload.get("source", "corpus"),
                domain=payload.get("domain", "general"),
                severity=payload.get("severity", "medium"),
                operator_applied=payload.get("operator_applied"),
            ))
    except Exception as exc:
        import logging
        logging.getLogger("ares.search").warning(
            "Qdrant semantic search failed: %s",
            sanitize_error_message(str(exc), default_message=type(exc).__name__),
        )
        raise HTTPException(status_code=503, detail="Semantic search is temporarily unavailable") from exc

    return SearchResponse(
        query=request.query,
        total_hits=len(hits),
        hits=hits,
    )
