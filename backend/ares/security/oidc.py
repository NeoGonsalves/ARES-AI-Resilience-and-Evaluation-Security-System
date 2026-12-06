"""OIDC JWT / JWKS verification helpers for federated ARES operators and service tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import threading
import time
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
import httpx

logger = logging.getLogger(__name__)


_HASH_ALGORITHMS = {
    "256": (hashes.SHA256, hashlib.sha256),
    "384": (hashes.SHA384, hashlib.sha384),
    "512": (hashes.SHA512, hashlib.sha512),
}

_EC_CURVES = {
    "256": ("P-256", ec.SECP256R1, 32),
    "384": ("P-384", ec.SECP384R1, 48),
    "512": ("P-521", ec.SECP521R1, 66),
}


def _b64url_decode(segment: str) -> bytes:
    """Decode an unpadded base64url segment."""
    if not isinstance(segment, str) or not segment:
        raise OidcVerificationError("Empty JWS segment.")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except Exception as exc:
        raise OidcVerificationError("Invalid base64url encoding in OIDC token.") from exc


def _b64url_to_int(segment: Any, field: str) -> int:
    """Decode an unsigned big-endian base64url integer JWK field."""
    if not isinstance(segment, str) or not segment:
        raise OidcVerificationError(f"JWK missing required field '{field}'.")
    raw = _b64url_decode(segment)
    return int.from_bytes(raw, byteorder="big")


def _parse_json_segment(segment: str, label: str) -> Dict[str, Any]:
    """Parse a base64url-encoded JWT JSON object segment."""
    raw = _b64url_decode(segment)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise OidcVerificationError(f"Malformed OIDC token {label}.") from exc
    if not isinstance(obj, dict):
        raise OidcVerificationError(f"OIDC token {label} must be a JSON object.")
    return obj


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class OidcVerificationError(Exception):
    """Raised when an OIDC bearer token fails validation or claim mapping."""


class OidcVerifier:
    """Verify OIDC JWT signatures against cached JWKS keys and strict iss/aud/exp claims."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str = "",
        algorithms: Optional[List[str]] = None,
        role_claim: str = "roles",
        admin_role: str = "ares_admin",
        org_claim: str = "org_id",
        static_jwks: Optional[Dict[str, Any]] = None,
        jwks_ttl_seconds: float = 300.0,
    ) -> None:
        self.issuer = (issuer or "").strip()
        self.audience = (audience or "").strip()
        self.jwks_url = (jwks_url or "").strip()
        self.algorithms = list(algorithms or ["RS256", "ES256"])
        self.role_claim = role_claim
        self.admin_role = admin_role
        self.org_claim = org_claim
        self._static_jwks = static_jwks
        self._jwks_ttl_seconds = float(jwks_ttl_seconds)
        self._cached_jwks: Optional[Dict[str, Any]] = static_jwks
        self._cached_at: float = time.monotonic() if static_jwks is not None else 0.0
        self._lock = threading.Lock()

    def _get_jwks(self, force_refresh: bool = False) -> Dict[str, Any]:
        if self._static_jwks is not None:
            return self._static_jwks
        if not self.jwks_url:
            raise OidcVerificationError("OIDC_JWKS_URL is not configured.")
        with self._lock:
            now = time.monotonic()
            if (
                not force_refresh
                and self._cached_jwks is not None
                and (now - self._cached_at) < self._jwks_ttl_seconds
            ):
                return self._cached_jwks
            try:
                resp = httpx.get(self.jwks_url, timeout=5.0)
                resp.raise_for_status()
                jwks = resp.json()
                if not isinstance(jwks, dict) or "keys" not in jwks:
                    raise OidcVerificationError("OIDC JWKS endpoint returned invalid keyset payload.")
                self._cached_jwks = jwks
                self._cached_at = now
                return jwks
            except OidcVerificationError:
                raise
            except Exception as exc:
                raise OidcVerificationError(f"Failed fetching OIDC JWKS: {exc}") from exc

    def _select_key(self, token: str, jwks: Dict[str, Any]) -> Any:
        parts = token.split(".")
        if len(parts) != 3:
            raise OidcVerificationError("Malformed OIDC token header.")
        header = _parse_json_segment(parts[0], "header")
        kid = header.get("kid")
        keys = jwks.get("keys") or []
        if kid:
            for k in keys:
                if isinstance(k, dict) and k.get("kid") == kid:
                    return k
            return None
        return keys[0] if keys else None

    def _verify_signature(
        self,
        *,
        alg: str,
        signing_input: bytes,
        signature: bytes,
        key: Dict[str, Any],
    ) -> None:
        """Verify JWS signature against JWK enforcing strict alg/kty correspondence."""
        if not isinstance(key, dict):
            raise OidcVerificationError("Invalid JWK entry.")
        if not alg or alg.lower() == "none" or alg not in self.algorithms:
            raise OidcVerificationError(f"Unsupported or disallowed JWS algorithm '{alg}'.")
        jwk_alg = key.get("alg")
        if jwk_alg is not None and str(jwk_alg).strip() != alg:
            raise OidcVerificationError("JWK algorithm does not match token header.")
        jwk_use = key.get("use")
        if jwk_use is not None and str(jwk_use).strip() != "sig":
            raise OidcVerificationError("JWK is not authorized for signing verification.")

        kty = str(key.get("kty") or "").strip()
        bits = alg[2:] if len(alg) >= 5 else ""
        if bits not in _HASH_ALGORITHMS:
            raise OidcVerificationError(f"Unsupported OIDC JWS algorithm '{alg}'.")
        hash_cls, std_hash = _HASH_ALGORITHMS[bits]

        if alg.startswith("HS"):
            if kty != "oct":
                raise OidcVerificationError("HS* algorithm requires 'oct' JWK.")
            secret = _b64url_decode(str(key.get("k") or ""))
            expected = hmac.new(secret, signing_input, std_hash).digest()
            if not hmac.compare_digest(expected, signature):
                raise OidcVerificationError("OIDC HMAC signature verification failed.")
            return

        if alg.startswith("RS"):
            if kty != "RSA":
                raise OidcVerificationError("RS* algorithm requires 'RSA' JWK.")
            n = _b64url_to_int(key.get("n"), "n")
            e = _b64url_to_int(key.get("e"), "e")
            pub_key = rsa.RSAPublicNumbers(e, n).public_key()
            try:
                pub_key.verify(signature, signing_input, padding.PKCS1v15(), hash_cls())
            except InvalidSignature as exc:
                raise OidcVerificationError("OIDC RSA signature verification failed.") from exc
            return

        if alg.startswith("ES"):
            if kty != "EC":
                raise OidcVerificationError("ES* algorithm requires 'EC' JWK.")
            expected_crv, curve_cls, coord_len = _EC_CURVES[bits]
            crv = str(key.get("crv") or "").strip()
            if crv != expected_crv:
                raise OidcVerificationError(f"EC JWK curve '{crv}' does not match '{alg}'.")
            x = _b64url_to_int(key.get("x"), "x")
            y = _b64url_to_int(key.get("y"), "y")
            if len(signature) != 2 * coord_len:
                raise OidcVerificationError("Invalid ECDSA signature length.")
            r = int.from_bytes(signature[:coord_len], byteorder="big")
            s = int.from_bytes(signature[coord_len:], byteorder="big")
            der_sig = encode_dss_signature(r, s)
            pub_key = ec.EllipticCurvePublicNumbers(x, y, curve_cls()).public_key()
            try:
                pub_key.verify(der_sig, signing_input, ec.ECDSA(hash_cls()))
            except InvalidSignature as exc:
                raise OidcVerificationError("OIDC ECDSA signature verification failed.") from exc
            return

        raise OidcVerificationError(f"Unsupported OIDC JWS algorithm '{alg}'.")

    def verify_token(self, token: str) -> Dict[str, Any]:
        """Validate JWT signature, expiry, issuer, audience, and map claims into auth context."""
        if not token or not isinstance(token, str) or token.count(".") != 2:
            raise OidcVerificationError("Invalid OIDC JWT format.")
        if not self.issuer or not self.audience:
            raise OidcVerificationError("OIDC_ISSUER and OIDC_AUDIENCE must be configured.")

        header_b64, payload_b64, sig_b64 = token.split(".")
        header = _parse_json_segment(header_b64, "header")
        alg = str(header.get("alg") or "").strip()

        jwks = self._get_jwks(force_refresh=False)
        key = self._select_key(token, jwks)
        if key is None:
            jwks = self._get_jwks(force_refresh=True)
            key = self._select_key(token, jwks)
        if key is None:
            raise OidcVerificationError("No matching JWK found for token kid.")

        self._verify_signature(
            alg=alg,
            signing_input=f"{header_b64}.{payload_b64}".encode("ascii"),
            signature=_b64url_decode(sig_b64),
            key=key,
        )

        claims = _parse_json_segment(payload_b64, "payload")
        now = time.time()

        exp = claims.get("exp")
        if not _is_number(exp):
            raise OidcVerificationError("OIDC token missing valid 'exp' claim.")
        if now >= float(exp):
            raise OidcVerificationError("OIDC token has expired.")

        if "nbf" in claims and claims.get("nbf") is not None:
            nbf = claims.get("nbf")
            if not _is_number(nbf) or now < float(nbf):
                raise OidcVerificationError("OIDC token is not yet valid ('nbf').")

        if "iat" in claims and claims.get("iat") is not None and not _is_number(claims.get("iat")):
            raise OidcVerificationError("OIDC token has invalid 'iat' claim.")

        if str(claims.get("iss") or "").strip() != self.issuer:
            raise OidcVerificationError("OIDC token issuer mismatch.")

        aud_val = claims.get("aud")
        if isinstance(aud_val, str):
            aud_ok = aud_val == self.audience
        elif isinstance(aud_val, list):
            aud_ok = self.audience in [str(a) for a in aud_val]
        else:
            aud_ok = False
        if not aud_ok:
            raise OidcVerificationError("OIDC token audience mismatch.")

        subject = str(claims.get("sub") or "").strip()
        if not subject:
            raise OidcVerificationError("OIDC token missing required 'sub' claim.")

        raw_roles = claims.get(self.role_claim)
        if isinstance(raw_roles, str):
            roles = {r.strip() for r in raw_roles.split(",") if r.strip()}
        elif isinstance(raw_roles, list):
            roles = {str(r).strip() for r in raw_roles if str(r).strip()}
        else:
            roles = set()

        is_admin = self.admin_role in roles
        org_val = claims.get(self.org_claim)
        org_id = str(org_val).strip() if org_val is not None and str(org_val).strip() else None
        if not is_admin and not org_id:
            raise OidcVerificationError("Non-admin OIDC token must include an organization claim.")

        email = str(claims.get("email") or f"{subject}@oidc.local").strip().lower()
        return {
            "authenticated": True,
            "auth_method": "oidc",
            "subject": subject,
            "user_email": email,
            "role": "admin" if is_admin else "tenant",
            "organization_id": None if is_admin else org_id,
            "is_admin": is_admin,
        }
