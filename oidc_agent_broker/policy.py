"""Least-privilege policy evaluation & downscoped MCP token minting."""

from __future__ import annotations

import time
import uuid

from .models import (
    ActorNode,
    AgentPrincipal,
    ExchangeDecision,
    McpServerSpec,
)
from .tokens import build_nested_act_claim, sign_hs256_jwt


class BrokerPolicyEngine:
    """Evaluates canonical ``AgentPrincipal`` permissions against MCP servers."""

    def __init__(
        self,
        servers: list[McpServerSpec] | None = None,
        *,
        broker_issuer: str = "https://broker.oidc-agents.local",
        signing_secret: str = "dev-broker-signing-secret-change-me",
    ) -> None:
        self._servers: dict[str, McpServerSpec] = {}
        self.broker_issuer = broker_issuer
        self._signing_secret = signing_secret
        for server in servers or []:
            self.register_server(server)

    def register_server(self, server: McpServerSpec) -> None:
        self._servers[server.server_id] = server

    def get_server(self, server_id: str) -> McpServerSpec:
        if server_id not in self._servers:
            raise KeyError(f"Unknown MCP server: {server_id!r}")
        return self._servers[server_id]

    def list_servers(self) -> list[McpServerSpec]:
        return list(self._servers.values())

    @staticmethod
    def _has_canonical_scope(
        granted: frozenset[str],
        denied: frozenset[str],
        required: str,
    ) -> bool:
        if required in denied:
            return False
        if required in granted:
            return True
        # Support wildcard canonical scope like `mcp:git:*` or `mcp:admin:*`
        parts = required.split(":")
        if len(parts) >= 2:
            domain_wildcard = f"{parts[0]}:{parts[1]}:*"
            if domain_wildcard in denied:
                return False
            if domain_wildcard in granted:
                return True
        if "mcp:*:*" in granted and "mcp:*:*" not in denied:
            return True
        return False

    def authorize_and_exchange(
        self,
        principal: AgentPrincipal,
        *,
        target_server: str,
        tool_name: str,
        requested_scopes: frozenset[str] = frozenset(),
        correlation_id: str | None = None,
        now: float | None = None,
    ) -> ExchangeDecision:
        """Evaluate access and mint a minimal, short-lived MCP server token."""
        if target_server not in self._servers:
            return ExchangeDecision(
                allowed=False,
                reason=f"Unknown target MCP server: {target_server}",
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        server = self._servers[target_server]
        if tool_name not in server.tools:
            return ExchangeDecision(
                allowed=False,
                reason=f"Tool {tool_name!r} is not registered on {target_server}",
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        tool = server.tools[tool_name]

        if (
            server.allowed_tenants
            and "*" not in server.allowed_tenants
            and principal.tenant_id not in server.allowed_tenants
        ):
            return ExchangeDecision(
                allowed=False,
                reason=(
                    f"Tenant {principal.tenant_id!r} is not allowed on "
                    f"{server.server_id}"
                ),
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        if server.require_actor_claim and not principal.actor_chain and not principal.agent_id:
            return ExchangeDecision(
                allowed=False,
                reason=(
                    f"Server {server.server_id} requires an agent actor claim "
                    "('act' or 'agent_id')"
                ),
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        if principal.delegation_depth > tool.max_delegation_depth:
            return ExchangeDecision(
                allowed=False,
                reason=(
                    f"Delegation depth {principal.delegation_depth} exceeds "
                    f"tool max_delegation_depth={tool.max_delegation_depth}"
                ),
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        if principal.clearance_level < tool.min_clearance:
            return ExchangeDecision(
                allowed=False,
                reason=(
                    f"Clearance level {principal.clearance_level} below "
                    f"required min_clearance={tool.min_clearance}"
                ),
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        effective_required = frozenset(tool.required_scopes | requested_scopes)
        missing = frozenset(
            scope
            for scope in effective_required
            if not self._has_canonical_scope(
                principal.canonical_scopes, principal.denied_scopes, scope
            )
        )
        if missing:
            return ExchangeDecision(
                allowed=False,
                reason=(
                    "Missing required canonical MCP permissions: "
                    + ", ".join(sorted(missing))
                ),
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                missing_scopes=missing,
                correlation_id=correlation_id,
            )

        # Least-privilege: mint ONLY the canonical scopes required for this tool/request
        downstream_scopes: list[str] = []
        unmapped: list[str] = []
        for c_scope in sorted(effective_required):
            mapped = server.downstream_scope_map.get(c_scope)
            if mapped is None:
                unmapped.append(c_scope)
            elif mapped not in downstream_scopes:
                downstream_scopes.append(mapped)

        if unmapped:
            return ExchangeDecision(
                allowed=False,
                reason=(
                    f"Server {server.server_id} has no downstream scope mapping for: "
                    + ", ".join(unmapped)
                ),
                target_server=target_server,
                tool_name=tool_name,
                principal=principal,
                correlation_id=correlation_id,
            )

        downstream_scopes.sort()
        issued_at = int(time.time() if now is None else now)
        expires_at = issued_at + server.token_ttl_seconds

        act_chain = principal.actor_chain
        if not act_chain and principal.agent_id:
            act_chain = (
                ActorNode(
                    sub=f"agent:{principal.agent_id}",
                    client_id=principal.agent_id,
                    vendor=principal.vendor,
                ),
            )
        broker_node = ActorNode(
            sub="broker:oidc-agent-broker",
            client_id="oidc-agent-broker",
            vendor="broker",
        )
        full_act_chain = act_chain + (broker_node,)

        claims: dict[str, object] = {
            "iss": self.broker_issuer,
            "sub": principal.sub,
            "aud": server.audience,
            "iat": issued_at,
            "exp": expires_at,
            "jti": str(uuid.uuid4()),
            "tid": principal.tenant_id,
            "scope": " ".join(downstream_scopes),
            "mcp_server": server.server_id,
            "mcp_tool": tool.tool_name,
            "auth_dialect": server.auth_dialect,
            "source_vendor": principal.vendor,
            "source_iss": principal.issuer,
            "delegation_depth": principal.delegation_depth,
            "act": build_nested_act_claim(full_act_chain),
        }
        if principal.email:
            claims["email"] = principal.email

        mcp_token = sign_hs256_jwt(claims, self._signing_secret)

        return ExchangeDecision(
            allowed=True,
            reason="Authorized and exchanged into least-privilege MCP token",
            target_server=target_server,
            tool_name=tool_name,
            principal=principal,
            granted_canonical_scopes=effective_required,
            granted_downstream_scopes=tuple(downstream_scopes),
            mcp_access_token=mcp_token,
            mcp_token_claims=claims,
            expires_in=server.token_ttl_seconds,
            correlation_id=correlation_id,
        )
