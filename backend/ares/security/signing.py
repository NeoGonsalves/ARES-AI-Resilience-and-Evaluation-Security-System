"""
ARES Server-Side HMAC-SHA256 Request Verification Engine.

Provides cryptographic request integrity, authenticity, and replay-attack
prevention compatible with the C# FastApiAresApiClient (.NET).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from typing import Dict, Optional, Set, Tuple

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

logger = logging.getLogger(__name__)


class HmacVerifier:
    """
    Validates HMAC-SHA256 signatures and guards against replay attacks.

    Canonical Request format (newline-separated):
    ---------------------------------------------
    1. HTTP Method in UPPERCASE (e.g. 'POST')
    2. Request path (e.g. '/api/gateway/enforce')
    3. Query string without leading '?' (e.g. 'limit=10')
    4. SHA256 hex digest of request body (empty string if no body)
    5. Unix timestamp in seconds (string)
    6. Unique nonce string
    """

    def __init__(
        self,
        key_store: Optional[Dict[str, str]] = None,
        default_secret: Optional[str] = None,
        max_clock_skew_seconds: int = 300,
        max_nonce_cache_size: int = 100_000,
        nonce_store=None,
        require_distributed_nonce_store: bool = False,
    ):
        self.key_store: Dict[str, str] = dict(key_store) if key_store else {}
        self.default_secret: Optional[str] = default_secret
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.max_nonce_cache_size = max(1, int(max_nonce_cache_size))
        self.nonce_store = nonce_store
        self.require_distributed_nonce_store = require_distributed_nonce_store
        self._nonce_cache: Dict[str, float] = {}
        self._lock = threading.Lock()

    def register_key(self, key_id: str, secret: str) -> None:
        """Register or update an HMAC signing key."""
        with self._lock:
            self.key_store[key_id] = secret

    def _purge_expired_nonces(self, now: float) -> None:
        """Purge nonces whose validity window has elapsed."""
        expired = [nonce for nonce, exp in self._nonce_cache.items() if exp < now]
        for nonce in expired:
            self._nonce_cache.pop(nonce, None)

    def verify(
        self,
        method: str,
        path: str,
        query: str,
        body: bytes | str,
        timestamp_str: str,
        nonce: str,
        signature: str,
        key_id: str = "ares-web",
    ) -> Tuple[bool, str]:
        """
        Verify request signature, clock drift, and nonce freshness.

        Returns:
            (is_valid, reason_or_message)
        """
        if not signature:
            return False, "Missing signature"
        if not timestamp_str:
            return False, "Missing timestamp"
        if not nonce:
            return False, "Missing nonce"

        # 1. Resolve secret key
        secret = self.key_store.get(key_id) or self.default_secret
        if not secret:
            return False, f"Unknown key_id '{key_id}' and no default HMAC secret configured"

        # 2. Clock skew validation (checked before touching nonce cache)
        try:
            req_time = int(timestamp_str)
        except (ValueError, TypeError):
            return False, "Malformed timestamp format (must be unix epoch integer)"

        now = int(time.time())
        if abs(now - req_time) > self.max_clock_skew_seconds:
            return (
                False,
                f"Clock skew exceeded: request timestamp {req_time} differs from server time {now} by >{self.max_clock_skew_seconds}s",
            )

        # 3. Canonical payload construction & HMAC-SHA256 verification BEFORE mutating nonce cache
        body_bytes = body.encode("utf-8") if isinstance(body, str) else (body or b"")
        body_sha256 = (
            hashlib.sha256(body_bytes).hexdigest().lower()
            if body_bytes
            else ""
        )
        canonical_parts = [
            method.upper(),
            path,
            query.lstrip("?"),
            body_sha256,
            str(timestamp_str),
            str(nonce),
        ]
        canonical = "\n".join(canonical_parts)

        computed = hmac.new(
            secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest().lower()

        if not hmac.compare_digest(computed, signature.lower()):
            return False, "HMAC signature mismatch"

        # 4. Replay attack prevention only for cryptographically verified requests
        ttl = max(1, req_time + self.max_clock_skew_seconds - now)
        if self.nonce_store is not None:
            # Redis SET NX EX makes replay detection atomic across API replicas.
            nonce_key = f"ares:hmac:nonce:{key_id}:{hashlib.sha256(nonce.encode()).hexdigest()}"
            try:
                accepted = self.nonce_store.set(nonce_key, "1", nx=True, ex=ttl)
            except Exception:
                logger.exception("Distributed HMAC nonce store is unavailable")
                return False, "Distributed replay protection is unavailable"
            if not accepted:
                return False, "Replay attack detected: nonce has already been processed"
        elif self.require_distributed_nonce_store:
            return False, "Distributed replay protection is not configured"
        else:
            with self._lock:
                self._purge_expired_nonces(now)
                if nonce in self._nonce_cache:
                    return False, f"Replay attack detected: nonce '{nonce}' has already been processed"
                if len(self._nonce_cache) >= self.max_nonce_cache_size:
                    excess = len(self._nonce_cache) - self.max_nonce_cache_size + 1
                    oldest = sorted(self._nonce_cache.items(), key=lambda kv: kv[1])[:excess]
                    for stale_nonce, _ in oldest:
                        self._nonce_cache.pop(stale_nonce, None)
                self._nonce_cache[nonce] = req_time + self.max_clock_skew_seconds

        return True, "Valid"


class HmacVerificationMiddleware(BaseHTTPMiddleware):
    """
    FastAPI / Starlette middleware enforcing HMAC request signatures.

    Modes:
    - ``enforcing``: Every non-exempt endpoint requires valid HMAC headers.
    - ``enforcing_critical``: Gateway enforcement, moderation, client management,
      and red-team endpoints require valid HMAC headers; other API-key-protected
      endpoints verify HMAC when signature headers are supplied.
    - ``permissive``: Verifies HMAC whenever signature headers are supplied
      (development/test default).
    - ``disabled``: Bypasses HMAC verification (forbidden in production).
    """

    ALLOWED_MODES = frozenset({"enforcing", "enforcing_critical", "permissive", "disabled"})
    DEFAULT_CRITICAL_PREFIXES = (
        "/api/gateway/",
        "/api/v1/clients",
        "/api/clients",
        "/api/v1/redteam",
        "/api/redteam",
        "/api/moderation",
        "/api/corpus",
        "/api/v1/corpus",
        "/api/stats/retrain",
        "/api/v1/stats/retrain",
    )
    MAX_SIGNED_BODY_BYTES = 10 * 1024 * 1024

    def __init__(
        self,
        app,
        verifier: HmacVerifier,
        enforce_mode: str = "permissive",
        exempt_paths: Optional[Set[str]] = None,
        critical_prefixes: Optional[Tuple[str, ...]] = None,
    ):
        super().__init__(app)
        mode_norm = (enforce_mode or "permissive").strip().lower()
        if mode_norm not in self.ALLOWED_MODES:
            raise ValueError(
                f"Invalid HMAC enforce_mode {enforce_mode!r}. Expected one of {sorted(self.ALLOWED_MODES)}."
            )
        self.verifier = verifier
        self.enforce_mode = mode_norm
        self.exempt_paths = exempt_paths or {
            "/healthz",
            "/health",
            "/metrics",
            "/docs",
            "/redoc",
            "/openapi.json",
        }
        self.critical_prefixes = critical_prefixes or self.DEFAULT_CRITICAL_PREFIXES

    def _is_critical_path(self, path: str) -> bool:
        return any(path.startswith(prefix) for prefix in self.critical_prefixes)

    async def dispatch(self, request: Request, call_next) -> Response:
        if self.enforce_mode == "disabled" or request.method.upper() == "OPTIONS":
            return await call_next(request)

        # Bypass health / doc paths
        if request.url.path in self.exempt_paths:
            return await call_next(request)

        # Extract headers
        signature = request.headers.get("X-Ares-Signature")
        timestamp = request.headers.get("X-Ares-Timestamp")
        nonce = request.headers.get("X-Ares-Nonce")
        key_id = request.headers.get("X-Ares-Key-Id", "ares-web")

        has_any_sig = any((signature, timestamp, nonce))
        has_sig_headers = bool(signature and timestamp and nonce)

        if not has_sig_headers:
            requires_hmac = (
                self.enforce_mode == "enforcing"
                or (self.enforce_mode == "enforcing_critical" and self._is_critical_path(request.url.path))
                or has_any_sig
            )
            if requires_hmac:
                return JSONResponse(
                    status_code=401,
                    content={
                        "code": "HMAC_AUTH_REQUIRED",
                        "message": "Missing HMAC signature headers (X-Ares-Signature, X-Ares-Timestamp, X-Ares-Nonce)",
                        "retryable": False,
                    },
                )
            return await call_next(request)

        # Guard against oversized pre-auth body buffering
        content_len_hdr = request.headers.get("Content-Length")
        if content_len_hdr:
            try:
                if int(content_len_hdr) > self.MAX_SIGNED_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "code": "PAYLOAD_TOO_LARGE",
                            "message": "Signed request payload exceeds maximum allowed size.",
                            "retryable": False,
                        },
                    )
            except ValueError:
                pass

        # Read body cleanly; Starlette BaseHTTPMiddleware caches `_body` while preserving `http.disconnect`
        body_bytes = await request.body()
        if len(body_bytes) > self.MAX_SIGNED_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": "Signed request payload exceeds maximum allowed size.",
                    "retryable": False,
                },
            )

        # Perform verification
        is_valid, reason = self.verifier.verify(
            method=request.method,
            path=request.url.path,
            query=request.url.query,
            body=body_bytes,
            timestamp_str=timestamp,
            nonce=nonce,
            signature=signature,
            key_id=key_id,
        )

        if not is_valid:
            logger.warning(
                "HMAC verification failed for %s %s [%s]: %s",
                request.method,
                request.url.path,
                key_id,
                reason,
            )
            return JSONResponse(
                status_code=403 if "mismatch" in reason else 401,
                content={
                    "code": "HMAC_SIGNATURE_INVALID",
                    "message": f"HMAC signature verification failed: {reason}",
                    "retryable": False,
                },
            )

        return await call_next(request)
