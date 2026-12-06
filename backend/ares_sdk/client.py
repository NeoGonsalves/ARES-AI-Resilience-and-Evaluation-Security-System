"""
ARES Python SDK Client
"""
import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Dict, Optional

import httpx

from ares_sdk.config import AresConfig
from ares_sdk.exceptions import AresAPIError, AresAuthenticationError, AresRateLimitError


class OptimizationResult(dict):
    """Dictionary supporting attribute access for response fields."""
    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"'OptimizationResult' object has no attribute '{name}'")


class AresClient:
    """Async Client for interfacing with the ARES Gateway & Prompt Optimizer."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "http://localhost:8000",
        *,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        http_client: Optional[httpx.AsyncClient] = None,
        hmac_secret: Optional[str] = None,
        key_id: str = "ares-sdk",
    ):
        self.config = AresConfig(api_key=api_key, base_url=base_url.rstrip("/"))
        self.hmac_secret = hmac_secret
        self.key_id = key_id
        self._owns_client = http_client is None
        if http_client is not None:
            self.client = http_client
        else:
            self.client = httpx.AsyncClient(
                headers={"X-Ares-Api-Key": api_key, "Content-Type": "application/json"},
                timeout=self.config.timeout,
                transport=transport,
            )

    def _sign_headers(self, method: str, path: str, body_bytes: bytes, query: str = "") -> Dict[str, str]:
        if not self.hmac_secret:
            return {}
        now_ts = str(int(time.time()))
        nonce = str(uuid.uuid4())
        body_sha256 = hashlib.sha256(body_bytes).hexdigest().lower() if body_bytes else ""
        canonical = f"{method.upper()}\n{path}\n{query}\n{body_sha256}\n{now_ts}\n{nonce}"
        signature = hmac.new(
            self.hmac_secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest().lower()
        return {
            "X-Ares-Key-Id": self.key_id,
            "X-Ares-Timestamp": now_ts,
            "X-Ares-Nonce": nonce,
            "X-Ares-Signature": signature,
        }

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
        headers: Dict[str, str] = {
            "X-Ares-Api-Key": self.config.api_key,
            "Content-Type": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)
        headers.update(self._sign_headers(method, path, body_bytes))

        try:
            response = await self.client.request(
                method,
                f"{self.config.base_url}{path}",
                content=body_bytes if json_body is not None else None,
                headers=headers,
            )
        except httpx.RequestError as exc:
            raise AresAPIError(f"Network error connecting to ARES API: {exc}") from exc

        if response.status_code in (401, 403):
            raise AresAuthenticationError(f"Authentication failed: {response.text}")
        if response.status_code == 429:
            raise AresRateLimitError(f"Rate limit exceeded: {response.text}")
        if response.status_code >= 400:
            raise AresAPIError(f"ARES API call failed ({response.status_code}): {response.text}")
        return response.json()

    async def optimize_prompt(
        self,
        prompt: str,
        domain: Optional[str] = None,
        target_fidelity: Optional[float] = None,
    ) -> OptimizationResult:
        """Optimize and compress a user prompt via `/api/v1/optimizer/optimize`."""
        payload: Dict[str, Any] = {
            "prompt": prompt,
            "domain": domain,
        }
        if target_fidelity is not None:
            payload["target_fidelity"] = target_fidelity
        data = await self._request("POST", "/api/v1/optimizer/optimize", json_body=payload)
        return OptimizationResult(data)

    async def optimize(
        self,
        prompt: str,
        *,
        org_id: Optional[str] = None,
        domain: Optional[str] = None,
        target_fidelity: Optional[float] = None,
        prefer_rule_compression: bool = False,
    ) -> OptimizationResult:
        """Optimize and compress a prompt with optional tenant scope."""
        payload: Dict[str, Any] = {
            "prompt": prompt,
            "prefer_rule_compression": prefer_rule_compression,
        }
        if org_id:
            payload["org_id"] = org_id
        if domain:
            payload["domain"] = domain
        if target_fidelity is not None:
            payload["target_fidelity"] = target_fidelity
        extra = {"X-Ares-Organization-Id": org_id} if org_id else None
        data = await self._request(
            "POST",
            "/api/v1/optimizer/optimize",
            json_body=payload,
            extra_headers=extra,
        )
        return OptimizationResult(data)

    async def enforce(
        self,
        prompt: str,
        application_name: str = "ARES App",
        *,
        system_prompt: Optional[str] = None,
        org_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Inspect and enforce security policies via `/api/gateway/enforce`."""
        payload: Dict[str, Any] = {
            "prompt": prompt,
            "application_name": application_name,
        }
        if system_prompt:
            payload["system_prompt"] = system_prompt
        if correlation_id:
            payload["correlation_id"] = correlation_id
        extra = {"X-Ares-Organization-Id": org_id} if org_id else None
        return await self._request(
            "POST",
            "/api/gateway/enforce",
            json_body=payload,
            extra_headers=extra,
        )

    async def health(self) -> Dict[str, Any]:
        """Check system health status."""
        return await self._request("GET", "/health")

    async def close(self):
        """Close underlying HTTP client connection if owned by this instance."""
        if self._owns_client:
            await self.client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
