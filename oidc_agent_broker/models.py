"""Core domain models for the Multi-Vendor OIDC-for-Agents Identity Broker."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ActorNode:
    """Single hop in an RFC 8693 ``act`` agent delegation chain."""

    sub: str
    client_id: str | None = None
    vendor: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"sub": self.sub}
        if self.client_id:
            data["client_id"] = self.client_id
        if self.vendor:
            data["vendor"] = self.vendor
        return data


@dataclass(frozen=True)
class AgentPrincipal:
    """Canonical normalized representation of a human user + acting AI agent(s)."""

    sub: str
    email: str | None
    tenant_id: str
    vendor: str
    issuer: str
    agent_id: str | None
    delegation_depth: int
    actor_chain: tuple[ActorNode, ...]
    canonical_scopes: frozenset[str]
    denied_scopes: frozenset[str]
    roles: frozenset[str]
    clearance_level: int
    raw_claims: dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sub": self.sub,
            "email": self.email,
            "tenant_id": self.tenant_id,
            "vendor": self.vendor,
            "issuer": self.issuer,
            "agent_id": self.agent_id,
            "delegation_depth": self.delegation_depth,
            "actor_chain": [node.to_dict() for node in self.actor_chain],
            "canonical_scopes": sorted(self.canonical_scopes),
            "denied_scopes": sorted(self.denied_scopes),
            "roles": sorted(self.roles),
            "clearance_level": self.clearance_level,
        }


@dataclass(frozen=True)
class VendorProfile:
    """Defines how a specific OIDC IdP vendor encodes agent & permission claims."""

    vendor_id: str
    display_name: str
    issuer: str
    audience: str
    scope_claim_paths: tuple[str, ...]
    role_claim_paths: tuple[str, ...]
    tenant_claim_path: str = "tid"
    agent_id_claim_paths: tuple[str, ...] = ("agent_id", "azp", "client_id")
    supports_rfc8693_act: bool = True
    scope_separator: str = " "
    scope_map: dict[str, tuple[str, ...]] = field(default_factory=dict)
    role_map: dict[str, tuple[str, ...]] = field(default_factory=dict)
    role_clearance: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class McpToolSpec:
    """Permission contract for an individual MCP tool exposed by an MCP server."""

    tool_name: str
    required_scopes: frozenset[str]
    min_clearance: int = 1
    max_delegation_depth: int = 2
    risk_tier: str = "medium"


@dataclass(frozen=True)
class McpServerSpec:
    """Target external MCP server specification and downstream token dialect."""

    server_id: str
    display_name: str
    audience: str
    auth_dialect: str
    token_ttl_seconds: int
    allowed_tenants: frozenset[str]
    require_actor_claim: bool
    downstream_scope_map: dict[str, str]
    tools: dict[str, McpToolSpec]


@dataclass(frozen=True)
class ExchangeRequest:
    """Broker request to authorize and mint a downscoped MCP token."""

    subject_token: str
    target_server: str
    tool_name: str
    requested_scopes: frozenset[str] = field(default_factory=frozenset)
    correlation_id: str | None = None


@dataclass(frozen=True)
class ExchangeDecision:
    """Outcome of broker policy evaluation and RFC 8693-style token exchange."""

    allowed: bool
    reason: str
    target_server: str
    tool_name: str
    principal: AgentPrincipal | None = None
    granted_canonical_scopes: frozenset[str] = field(default_factory=frozenset)
    granted_downstream_scopes: tuple[str, ...] = ()
    missing_scopes: frozenset[str] = field(default_factory=frozenset)
    mcp_access_token: str | None = None
    mcp_token_claims: dict[str, Any] | None = None
    expires_in: int = 0
    correlation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "target_server": self.target_server,
            "tool_name": self.tool_name,
            "principal": self.principal.to_dict() if self.principal else None,
            "granted_canonical_scopes": sorted(self.granted_canonical_scopes),
            "granted_downstream_scopes": list(self.granted_downstream_scopes),
            "missing_scopes": sorted(self.missing_scopes),
            "mcp_access_token": self.mcp_access_token,
            "mcp_token_claims": self.mcp_token_claims,
            "expires_in": self.expires_in,
            "correlation_id": self.correlation_id,
        }


@dataclass(frozen=True)
class AuditEvent:
    """Structured audit log entry for every identity normalization or exchange."""

    timestamp: float
    event_type: str
    allowed: bool
    vendor: str | None
    sub: str | None
    agent_id: str | None
    delegation_depth: int | None
    target_server: str
    tool_name: str
    granted_scopes: tuple[str, ...]
    reason: str
    correlation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InteropIssue:
    """Interoperability / fragmentation gap detected between an IdP and MCP server."""

    severity: str
    vendor_id: str
    server_id: str
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InteropReport:
    """Summary of multi-vendor OIDC-for-Agents compatibility across MCP servers."""

    vendor_count: int
    server_count: int
    pair_count: int
    compatible_pairs: int
    issues: tuple[InteropIssue, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor_count": self.vendor_count,
            "server_count": self.server_count,
            "pair_count": self.pair_count,
            "compatible_pairs": self.compatible_pairs,
            "issues": [issue.to_dict() for issue in self.issues],
        }
