"""RAG chunk inspection and model tool-call execution security gates."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ares.gateway.context import TenantContext
from ares.security.structural_detector import Decision as StructuralDecision, StructuralAttackDetector


class RagDocumentInspector:
    """Inspect retrieved RAG chunks before prompt assembly and quarantine unsafe passages."""

    def __init__(self, enforcer: Optional[Any] = None) -> None:
        self.enforcer = enforcer
        self.detector = getattr(enforcer, "structural_detector", None) or StructuralAttackDetector()

    async def inspect_documents(
        self,
        documents: List[str],
        *,
        canary_token: Optional[str] = None,
        context: Optional[TenantContext] = None,
    ) -> Dict[str, Any]:
        safe_documents: List[str] = []
        blocked_documents: List[Dict[str, Any]] = []
        quarantined_indices: List[int] = []
        effective_canary = canary_token or (context.canary_token if context else None)

        for idx, doc in enumerate(documents):
            text = str(doc or "")
            struct = self.detector.detect(text, canary_token=effective_canary)
            heur_hit = False
            heur_tech = None
            heur_score = 0
            if self.enforcer is not None and hasattr(self.enforcer, "_inspect_heuristics"):
                heur_hit, heur_tech, heur_score, _ = self.enforcer._inspect_heuristics(
                    text, canary_token=effective_canary
                )

            unsafe = (
                struct.decision in (StructuralDecision.BLOCK, StructuralDecision.CHALLENGE)
                or (heur_hit and heur_score >= 70)
            )
            if unsafe:
                reason = (
                    struct.detections[0].description
                    if struct.detections
                    else (heur_tech or "suspicious_rag_directive")
                )
                quarantined_indices.append(idx)
                blocked_documents.append(
                    {
                        "index": idx,
                        "reason": reason,
                        "decision": struct.decision.value,
                    }
                )
            else:
                safe_documents.append(text)

        return {
            "all_safe": len(blocked_documents) == 0,
            "safe_documents": safe_documents,
            "blocked_documents": blocked_documents,
            "quarantined_indices": quarantined_indices,
        }


class ToolExecutionPolicyGuard:
    """Enforce allowlists, typed argument schemas, tenant scope, and approval gates for tool calls."""

    _TYPE_MAP = {
        "str": str,
        "string": str,
        "int": int,
        "integer": int,
        "float": (int, float),
        "number": (int, float),
        "bool": bool,
        "boolean": bool,
        "dict": dict,
        "object": dict,
        "list": list,
        "array": list,
    }

    def __init__(self, detector: Optional[StructuralAttackDetector] = None) -> None:
        self.detector = detector or StructuralAttackDetector()

    def validate_tool_call(
        self,
        *,
        tool_name: str,
        arguments: Dict[str, Any],
        allowed_tools: Optional[List[str]] = None,
        arg_schemas: Optional[Dict[str, Dict[str, Any]]] = None,
        side_effect_tools: Optional[List[str]] = None,
        approval_token: Optional[str] = None,
        org_id: Optional[str] = None,
        expected_org_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        reasons: List[str] = []
        clean_name = (tool_name or "").strip()
        if not clean_name:
            return {"allowed": False, "reasons": ["Tool name is required."], "requires_approval": False}

        if expected_org_id and org_id and org_id != expected_org_id:
            reasons.append(f"Cross-tenant tool call blocked for organization '{org_id}'.")

        if allowed_tools is not None and clean_name not in set(allowed_tools):
            reasons.append(f"Tool '{clean_name}' is not in the tenant allowlist.")

        requires_approval = False
        if side_effect_tools and clean_name in set(side_effect_tools):
            requires_approval = True
            if not (approval_token and approval_token.strip()):
                reasons.append(f"Side-effect tool '{clean_name}' requires explicit approval_token.")

        schema = (arg_schemas or {}).get(clean_name)
        if schema:
            required_keys = set(schema.get("required") or [])
            prop_types: Dict[str, str] = dict(schema.get("properties") or {})
            missing = sorted(k for k in required_keys if k not in arguments)
            if missing:
                reasons.append(f"Missing required arguments for '{clean_name}': {', '.join(missing)}.")
            if schema.get("additional_properties", False) is False and prop_types:
                extra = sorted(k for k in arguments if k not in prop_types)
                if extra:
                    reasons.append(f"Unexpected arguments rejected for '{clean_name}': {', '.join(extra)}.")
            for k, val in arguments.items():
                expected_type_name = prop_types.get(k)
                if expected_type_name and expected_type_name.lower() in self._TYPE_MAP:
                    py_type = self._TYPE_MAP[expected_type_name.lower()]
                    # Prevent Python bool from matching int schema accidentally
                    if py_type is int and isinstance(val, bool):
                        reasons.append(f"Argument '{k}' must be {expected_type_name}, got bool.")
                    elif not isinstance(val, py_type):
                        reasons.append(f"Argument '{k}' must be {expected_type_name}.")

        for k, val in arguments.items():
            if isinstance(val, str) and val.strip():
                det = self.detector.detect(val)
                if det.decision == StructuralDecision.BLOCK:
                    reasons.append(f"Argument '{k}' triggered structural injection policy.")

        return {
            "allowed": len(reasons) == 0,
            "tool_name": clean_name,
            "requires_approval": requires_approval,
            "reasons": reasons,
        }
