"""Multi-vendor OIDC claim adapters normalizing heterogeneous IdP dialects."""

from __future__ import annotations

from typing import Any

from .models import ActorNode, AgentPrincipal, VendorProfile
from .tokens import TokenError, extract_actor_chain


def _get_nested(claims: dict[str, Any], dotted_path: str) -> Any:
    """Resolve a dotted path inside a JWT claims dictionary."""
    if dotted_path in claims:
        return claims[dotted_path]
    current: Any = claims
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _extract_string_tokens(value: Any, separator: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(separator) if item.strip()]
    if isinstance(value, (list, tuple, set)):
        items: list[str] = []
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                items.append(entry.strip())
        return items
    return []


class VendorAdapterRegistry:
    """Maintains vendor claim profiles and normalizes tokens into ``AgentPrincipal``."""

    def __init__(self, profiles: list[VendorProfile] | None = None) -> None:
        self._by_vendor: dict[str, VendorProfile] = {}
        self._by_issuer: dict[str, VendorProfile] = {}
        for profile in profiles or []:
            self.register(profile)

    def register(self, profile: VendorProfile) -> None:
        self._by_vendor[profile.vendor_id] = profile
        self._by_issuer[profile.issuer] = profile

    def get(self, vendor_id: str) -> VendorProfile:
        if vendor_id not in self._by_vendor:
            raise KeyError(f"Unknown OIDC vendor profile: {vendor_id!r}")
        return self._by_vendor[vendor_id]

    def resolve_by_issuer(self, issuer: str) -> VendorProfile:
        if issuer not in self._by_issuer:
            raise TokenError(f"Unrecognized OIDC issuer: {issuer!r}")
        return self._by_issuer[issuer]

    def list_profiles(self) -> list[VendorProfile]:
        return list(self._by_vendor.values())

    def normalize_claims(
        self,
        claims: dict[str, Any],
        *,
        vendor_id: str | None = None,
    ) -> AgentPrincipal:
        """Convert vendor-specific OIDC claims into a canonical ``AgentPrincipal``."""
        issuer = claims.get("iss")
        if not isinstance(issuer, str) or not issuer:
            raise TokenError("Claims missing required string 'iss'")

        profile = (
            self.get(vendor_id)
            if vendor_id is not None
            else self.resolve_by_issuer(issuer)
        )

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            raise TokenError("Claims missing required string 'sub'")

        raw_scopes: list[str] = []
        for path in profile.scope_claim_paths:
            raw_scopes.extend(
                _extract_string_tokens(
                    _get_nested(claims, path), profile.scope_separator
                )
            )

        raw_roles: list[str] = []
        for path in profile.role_claim_paths:
            raw_roles.extend(
                _extract_string_tokens(_get_nested(claims, path), " ")
            )

        canonical_scopes: set[str] = set()
        for raw_scope in raw_scopes:
            if raw_scope.startswith("mcp:"):
                canonical_scopes.add(raw_scope)
            elif raw_scope in profile.scope_map:
                canonical_scopes.update(profile.scope_map[raw_scope])

        for raw_role in raw_roles:
            if raw_role in profile.role_map:
                canonical_scopes.update(profile.role_map[raw_role])

        denied_scopes = set(
            _extract_string_tokens(claims.get("denied_scopes"), " ")
        )

        agent_id: str | None = None
        for path in profile.agent_id_claim_paths:
            candidate = _get_nested(claims, path)
            if isinstance(candidate, str) and candidate:
                agent_id = candidate
                break

        # Vendor-specific agent_delegation fallback if RFC 8693 `act` is absent
        actor_chain = extract_actor_chain(claims)
        if not actor_chain and isinstance(claims.get("delegated_by"), str):
            fallback_agent = agent_id or "unknown"
            actor_chain = (
                ActorNode(
                    sub=f"agent:{fallback_agent}",
                    client_id=agent_id,
                    vendor=profile.vendor_id,
                ),
            )

        if agent_id is None and actor_chain:
            agent_id = actor_chain[-1].client_id or actor_chain[-1].sub

        tenant_raw = _get_nested(claims, profile.tenant_claim_path)
        tenant_id = str(tenant_raw) if tenant_raw else "default"

        clearance_level = 1
        for role in raw_roles:
            clearance_level = max(
                clearance_level, profile.role_clearance.get(role, 1)
            )
        if isinstance(claims.get("clearance_level"), int):
            clearance_level = max(clearance_level, int(claims["clearance_level"]))

        delegation_depth = len(actor_chain)
        if delegation_depth == 0 and agent_id is not None:
            # Direct autonomous agent acting without nested `act`
            delegation_depth = 1

        email_val = claims.get("email") or claims.get("preferred_username")
        email = str(email_val) if isinstance(email_val, str) and email_val else None

        return AgentPrincipal(
            sub=sub,
            email=email,
            tenant_id=tenant_id,
            vendor=profile.vendor_id,
            issuer=issuer,
            agent_id=agent_id,
            delegation_depth=delegation_depth,
            actor_chain=actor_chain,
            canonical_scopes=frozenset(canonical_scopes - denied_scopes),
            denied_scopes=frozenset(denied_scopes),
            roles=frozenset(raw_roles),
            clearance_level=clearance_level,
            raw_claims=dict(claims),
        )
