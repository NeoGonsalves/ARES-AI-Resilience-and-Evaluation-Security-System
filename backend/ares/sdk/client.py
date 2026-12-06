"""
ARES Python SDK Client.

Provides an asynchronous HTTP client with built-in HMAC-SHA256 request signing,
tenant context propagation, and structured response handling.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid
from typing import Any, Dict, Optional

import httpx

logger = logging.getLogger(__name__)


class AresClientError(Exception):
    """Exception raised for ARES client errors."""
    pass


class AresClient:
    """
    Client for interacting with the ARES Gateway and API.
    Supports HMAC signing, tenant routing, and error resilience.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: Optional[str] = None,
        key_id: Optional[str] = None,
        secret: Optional[str] = None,
        organization_id: Optional[str] = None,
        project_id: Optional[str] = None,
        timeout: float = 5.0,
        http_client: Optional[httpx.AsyncClient] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.key_id = key_id
        self.secret = secret
        self.organization_id = organization_id
        self.project_id = project_id
        self.timeout = timeout
        self._external_client = http_client

    def _sign_request(
        self,
        method: str,
        path: str,
        body_bytes: bytes,
    ) -> Dict[str, str]:
        """Compute canonical HMAC-SHA256 headers matching ARES HmacVerifier."""
        if not self.key_id or not self.secret:
            return {}

        now_ts = str(int(time.time()))
        nonce = str(uuid.uuid4())
        body_sha256 = (
            hashlib.sha256(body_bytes).hexdigest().lower()
            if body_bytes
            else ""
        )

        canonical = f"{method.upper()}\n{path}\n\n{body_sha256}\n{now_ts}\n{nonce}"
        signature = hmac.new(
            self.secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest().lower()

        return {
            "X-Ares-Key-Id": self.key_id,
            "X-Ares-Timestamp": now_ts,
            "X-Ares-Nonce": nonce,
            "X-Ares-Signature": signature,
        }

    async def _post_json(
        self,
        path: str,
        payload: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Serialize, optionally HMAC-sign, and POST a JSON payload to the ARES API."""
        url = f"{self.base_url}{path}"
        body_bytes = json.dumps(payload).encode("utf-8")

        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-Ares-Api-Key"] = self.api_key
        if self.organization_id:
            headers["X-Ares-Organization-Id"] = self.organization_id
        if self.project_id:
            headers["X-Ares-Project-Id"] = self.project_id
        if extra_headers:
            headers.update(extra_headers)
        headers.update(self._sign_request("POST", path, body_bytes))

        try:
            if self._external_client is not None:
                response = await self._external_client.post(
                    url,
                    content=body_bytes,
                    headers=headers,
                    timeout=self.timeout,
                )
            else:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    response = await client.post(
                        url,
                        content=body_bytes,
                        headers=headers,
                    )

            if response.status_code >= 400:
                raise AresClientError(
                    f"ARES Gateway returned HTTP {response.status_code}: {response.text}"
                )

            return response.json()
        except httpx.RequestError as exc:
            raise AresClientError(f"Failed to communicate with ARES Gateway: {exc}") from exc

    async def enforce(
        self,
        prompt: str,
        application_name: Optional[str] = None,
        tenant_id: str = "default",
        system_prompt: Optional[str] = None,
        correlation_id: Optional[str] = None,
        canary_token: Optional[str] = None,
        block_threshold: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Send an enforcement request to `/api/gateway/enforce`."""
        resolved_app = application_name or self.project_id or tenant_id or "ARES App"
        payload: Dict[str, Any] = {
            "prompt": prompt,
            "application_name": resolved_app,
        }
        if system_prompt:
            payload["system_prompt"] = system_prompt
        if correlation_id:
            payload["correlation_id"] = correlation_id

        extra_headers: Dict[str, str] = {}
        if not self.organization_id and tenant_id and tenant_id != "default":
            extra_headers["X-Ares-Organization-Id"] = tenant_id
        if canary_token:
            extra_headers["X-Ares-Canary-Token"] = canary_token
        if block_threshold is not None:
            extra_headers["X-Ares-Block-Threshold"] = str(block_threshold)

        return await self._post_json("/api/gateway/enforce", payload, extra_headers=extra_headers)

    async def optimize(
        self,
        prompt: str,
        org_id: Optional[str] = None,
        domain: Optional[str] = None,
        target_fidelity: Optional[float] = None,
        prefer_rule_compression: bool = False,
    ) -> Dict[str, Any]:
        """Optimize and compress a prompt via `/api/v1/optimizer/optimize`."""
        payload: Dict[str, Any] = {
            "prompt": prompt,
            "prefer_rule_compression": prefer_rule_compression,
        }
        if org_id or self.organization_id:
            payload["org_id"] = org_id or self.organization_id
        if domain:
            payload["domain"] = domain
        if target_fidelity is not None:
            payload["target_fidelity"] = target_fidelity
        return await self._post_json("/api/v1/optimizer/optimize", payload)
