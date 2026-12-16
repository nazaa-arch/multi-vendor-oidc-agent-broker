"""Zero-dependency JWT (HS256) and RFC 8693 ``act`` delegation chain utilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from .models import ActorNode


class TokenError(ValueError):
    """Raised when an OIDC or brokered JWT fails validation."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:  # pragma: no cover - defensive decode guard
        raise TokenError("Invalid base64url segment in JWT") from exc


def sign_hs256_jwt(
    claims: dict[str, Any],
    secret: str,
    *,
    kid: str = "broker-hs256-v1",
) -> str:
    """Sign a compact JWT using HMAC-SHA256 (stdlib-only)."""
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    header_b64 = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_unverified_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode JWT header and payload without verifying signature."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise TokenError("JWT must have exactly three dot-separated segments")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except TokenError:
        raise
    except Exception as exc:
        raise TokenError("Malformed JSON in JWT header or payload") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("JWT header and payload must be JSON objects")
    return header, payload


def verify_hs256_jwt(
    token: str,
    secret: str,
    *,
    expected_issuer: str | None = None,
    expected_audience: str | None = None,
    now: float | None = None,
    leeway_seconds: int = 30,
) -> dict[str, Any]:
    """Verify HS256 signature and standard OIDC time/issuer/audience claims."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise TokenError("JWT must have exactly three dot-separated segments")

    header, payload = decode_unverified_jwt(token)
    if header.get("alg") != "HS256":
        raise TokenError(f"Unsupported JWT alg: {header.get('alg')!r}")

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = hmac.new(
        secret.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    actual_sig = _b64url_decode(parts[2])
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise TokenError("Invalid JWT signature")

    current_time = time.time() if now is None else now

    exp = payload.get("exp")
    if exp is not None:
        if not isinstance(exp, (int, float)):
            raise TokenError("Claim 'exp' must be numeric")
        if current_time > float(exp) + leeway_seconds:
            raise TokenError("Token has expired")

    nbf = payload.get("nbf")
    if nbf is not None:
        if not isinstance(nbf, (int, float)):
            raise TokenError("Claim 'nbf' must be numeric")
        if current_time + leeway_seconds < float(nbf):
            raise TokenError("Token is not yet valid (nbf)")

    if expected_issuer is not None and payload.get("iss") != expected_issuer:
        raise TokenError(
            f"Issuer mismatch: expected {expected_issuer!r}, got {payload.get('iss')!r}"
        )

    if expected_audience is not None:
        aud = payload.get("aud")
        valid_aud = (
            aud == expected_audience
            if isinstance(aud, str)
            else isinstance(aud, list) and expected_audience in aud
        )
        if not valid_aud:
            raise TokenError(
                f"Audience mismatch: expected {expected_audience!r}, got {aud!r}"
            )

    if not payload.get("sub") or not isinstance(payload.get("sub"), str):
        raise TokenError("Token missing required string 'sub' claim")

    return payload


def extract_actor_chain(claims: dict[str, Any], *, max_chain_scan: int = 16) -> tuple[ActorNode, ...]:
    """Extract nested RFC 8693 ``act`` claims from outer actor to deepest delegate."""
    nodes: list[ActorNode] = []
    current = claims.get("act")
    depth = 0
    while isinstance(current, dict) and depth < max_chain_scan:
        sub = current.get("sub")
        if not isinstance(sub, str) or not sub:
            raise TokenError("Malformed 'act' claim: missing non-empty 'sub'")
        client_id = current.get("client_id") or current.get("azp")
        vendor = current.get("vendor")
        nodes.append(
            ActorNode(
                sub=sub,
                client_id=str(client_id) if client_id is not None else None,
                vendor=str(vendor) if vendor is not None else None,
            )
        )
        current = current.get("act")
        depth += 1

    if isinstance(current, dict):
        raise TokenError("Delegation chain exceeds maximum inspection depth")

    return tuple(nodes)


def build_nested_act_claim(chain: tuple[ActorNode, ...]) -> dict[str, Any] | None:
    """Serialize an ``ActorNode`` sequence into RFC 8693 nested ``act`` JSON."""
    if not chain:
        return None
    nested: dict[str, Any] | None = None
    for node in reversed(chain):
        entry = node.to_dict()
        if nested is not None:
            entry["act"] = nested
        nested = entry
    return nested
