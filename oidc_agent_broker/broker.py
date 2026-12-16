"""High-level Multi-Vendor OIDC-for-Agents Identity Broker facade."""

from __future__ import annotations

import time
from typing import Any

from .adapters import VendorAdapterRegistry
from .audit import AuditLogger, evaluate_interop_matrix
from .models import (
    AgentPrincipal,
    ExchangeDecision,
    ExchangeRequest,
    InteropReport,
    McpServerSpec,
    McpToolSpec,
    VendorProfile,
)
from .policy import BrokerPolicyEngine
from .tokens import (
    TokenError,
    decode_unverified_jwt,
    sign_hs256_jwt,
    verify_hs256_jwt,
)


class IdentityBroker:
    """Normalizes multi-vendor OIDC agent tokens and mints least-privilege MCP tokens."""

    def __init__(
        self,
        *,
        adapters: VendorAdapterRegistry,
        policy: BrokerPolicyEngine,
        vendor_secrets: dict[str, str] | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.adapters = adapters
        self.policy = policy
        self._vendor_secrets = dict(vendor_secrets or {})
        self.audit = audit or AuditLogger()

    def register_vendor_secret(self, vendor_id: str, secret: str) -> None:
        self._vendor_secrets[vendor_id] = secret

    def mint_vendor_token(
        self,
        vendor_id: str,
        claims: dict[str, Any],
        *,
        ttl_seconds: int = 900,
        now: float | None = None,
    ) -> str:
        """Helper to mint a signed vendor-dialect OIDC token for testing/demos."""
        profile = self.adapters.get(vendor_id)
        secret = self._vendor_secrets.get(vendor_id)
        if not secret:
            raise KeyError(f"No signing secret configured for vendor {vendor_id!r}")

        issued_at = int(time.time() if now is None else now)
        full_claims = {
            "iss": profile.issuer,
            "aud": profile.audience,
            "iat": issued_at,
            "exp": issued_at + ttl_seconds,
            **claims,
        }
        return sign_hs256_jwt(full_claims, secret, kid=f"{vendor_id}-key-1")

    def verify_and_normalize(
        self,
        subject_token: str,
        *,
        now: float | None = None,
    ) -> AgentPrincipal:
        """Verify an incoming vendor OIDC JWT and normalize it to ``AgentPrincipal``."""
        _, unverified = decode_unverified_jwt(subject_token)
        issuer = unverified.get("iss")
        if not isinstance(issuer, str) or not issuer:
            raise TokenError("Incoming token missing 'iss' claim")

        profile = self.adapters.resolve_by_issuer(issuer)
        secret = self._vendor_secrets.get(profile.vendor_id)
        if not secret:
            raise TokenError(
                f"No verification key configured for vendor {profile.vendor_id!r}"
            )

        verified = verify_hs256_jwt(
            subject_token,
            secret,
            expected_issuer=profile.issuer,
            expected_audience=profile.audience,
            now=now,
        )
        return self.adapters.normalize_claims(verified, vendor_id=profile.vendor_id)

    def normalize_unverified_claims(
        self,
        claims: dict[str, Any],
        *,
        vendor_id: str | None = None,
    ) -> AgentPrincipal:
        """Normalize raw JSON claims directly (useful for inspection/simulation)."""
        return self.adapters.normalize_claims(claims, vendor_id=vendor_id)

    def exchange(
        self,
        request: ExchangeRequest,
        *,
        now: float | None = None,
    ) -> ExchangeDecision:
        """Verify upstream OIDC token, apply policy, and emit downscoped MCP token."""
        try:
            principal = self.verify_and_normalize(request.subject_token, now=now)
        except TokenError as exc:
            decision = ExchangeDecision(
                allowed=False,
                reason=f"Token validation failed: {exc}",
                target_server=request.target_server,
                tool_name=request.tool_name,
                correlation_id=request.correlation_id,
            )
            self.audit.record_exchange(decision, timestamp=now)
            return decision

        decision = self.policy.authorize_and_exchange(
            principal,
            target_server=request.target_server,
            tool_name=request.tool_name,
            requested_scopes=request.requested_scopes,
            correlation_id=request.correlation_id,
            now=now,
        )
        self.audit.record_exchange(decision, timestamp=now)
        return decision

    def interop_report(self) -> InteropReport:
        return evaluate_interop_matrix(
            self.adapters.list_profiles(),
            self.policy.list_servers(),
        )


def create_default_broker(
    *,
    broker_secret: str = "dev-broker-signing-secret-change-me",
    audit_log_path: str | None = None,
) -> IdentityBroker:
    """Build a pre-configured multi-vendor broker covering common OIDC & MCP dialects."""
    vendors = [
        VendorProfile(
            vendor_id="okta",
            display_name="Okta Workforce Identity",
            issuer="https://corp.okta.com/oauth2/default",
            audience="api://agent-broker",
            scope_claim_paths=("scp", "scope"),
            role_claim_paths=("groups",),
            tenant_claim_path="org_id",
            agent_id_claim_paths=("agent_id", "cid"),
            supports_rfc8693_act=True,
            scope_map={
                "code.read": ("mcp:git:read", "mcp:fs:read"),
                "code.write": ("mcp:git:pr", "mcp:fs:write"),
                "db.readonly": ("mcp:db:query",),
                "db.admin": ("mcp:db:query", "mcp:db:mutate"),
                "slack.notify": ("mcp:slack:post",),
                "infra.deploy": ("mcp:cloud:deploy",),
            },
            role_map={
                "Engineering": ("mcp:git:read", "mcp:fs:read"),
                "PlatformAdmin": ("mcp:cloud:deploy", "mcp:db:query"),
            },
            role_clearance={"Engineering": 2, "PlatformAdmin": 4},
        ),
        VendorProfile(
            vendor_id="entra",
            display_name="Microsoft Entra ID",
            issuer="https://login.microsoftonline.com/contoso-tenant/v2.0",
            audience="api://agent-broker",
            scope_claim_paths=("scp",),
            role_claim_paths=("roles", "wids"),
            tenant_claim_path="tid",
            agent_id_claim_paths=("azp", "appid"),
            supports_rfc8693_act=True,
            scope_map={
                "Files.Read": ("mcp:fs:read",),
                "Files.ReadWrite": ("mcp:fs:read", "mcp:fs:write"),
                "Repositories.Read": ("mcp:git:read",),
                "Repositories.PullRequest": ("mcp:git:pr",),
                "SQL.Read": ("mcp:db:query",),
                "SQL.Write": ("mcp:db:mutate",),
                "ChannelMessage.Send": ("mcp:slack:post",),
            },
            role_map={
                "Agent.Operator": ("mcp:git:read", "mcp:db:query"),
                "Cloud.ReleaseManager": ("mcp:cloud:deploy",),
            },
            role_clearance={"Agent.Operator": 2, "Cloud.ReleaseManager": 4},
        ),
        VendorProfile(
            vendor_id="keycloak",
            display_name="Keycloak Enterprise OIDC",
            issuer="https://sso.internal.example/realms/agents",
            audience="api://agent-broker",
            scope_claim_paths=("scope",),
            role_claim_paths=("realm_access.roles", "resource_access.mcp.roles"),
            tenant_claim_path="tenant",
            agent_id_claim_paths=("azp", "client_id"),
            supports_rfc8693_act=True,
            scope_map={
                "git:read": ("mcp:git:read",),
                "git:pr": ("mcp:git:pr",),
                "fs:read": ("mcp:fs:read",),
                "fs:write": ("mcp:fs:write",),
                "pg:select": ("mcp:db:query",),
                "pg:dml": ("mcp:db:mutate",),
                "chat:post": ("mcp:slack:post",),
            },
            role_map={
                "mcp-reader": ("mcp:git:read", "mcp:fs:read", "mcp:db:query"),
                "mcp-deployer": ("mcp:cloud:deploy",),
            },
            role_clearance={"mcp-reader": 2, "mcp-deployer": 4},
        ),
        VendorProfile(
            vendor_id="auth0",
            display_name="Auth0 AI Agents",
            issuer="https://acme-ai.us.auth0.com/",
            audience="api://agent-broker",
            scope_claim_paths=("permissions", "scope"),
            role_claim_paths=("https://acme-ai.example/roles",),
            tenant_claim_path="org_id",
            agent_id_claim_paths=("azp", "agent_id"),
            supports_rfc8693_act=False,
            scope_map={
                "read:repos": ("mcp:git:read",),
                "write:pull_requests": ("mcp:git:pr",),
                "read:files": ("mcp:fs:read",),
                "write:files": ("mcp:fs:write",),
                "query:postgres": ("mcp:db:query",),
                "post:messages": ("mcp:slack:post",),
            },
            role_map={
                "developer": ("mcp:git:read", "mcp:fs:read"),
                "sre": ("mcp:cloud:deploy", "mcp:db:query"),
            },
            role_clearance={"developer": 2, "sre": 3},
        ),
    ]

    servers = [
        McpServerSpec(
            server_id="github-mcp",
            display_name="GitHub MCP Server",
            audience="mcp://github.internal",
            auth_dialect="oauth-token-exchange",
            token_ttl_seconds=300,
            allowed_tenants=frozenset({"*"}),
            require_actor_claim=True,
            downstream_scope_map={
                "mcp:git:read": "repo:contents:read",
                "mcp:git:pr": "repo:pull_requests:write",
            },
            tools={
                "read_file": McpToolSpec(
                    tool_name="read_file",
                    required_scopes=frozenset({"mcp:git:read"}),
                    min_clearance=1,
                    max_delegation_depth=3,
                    risk_tier="low",
                ),
                "open_pull_request": McpToolSpec(
                    tool_name="open_pull_request",
                    required_scopes=frozenset({"mcp:git:read", "mcp:git:pr"}),
                    min_clearance=2,
                    max_delegation_depth=2,
                    risk_tier="high",
                ),
            },
        ),
        McpServerSpec(
            server_id="postgres-mcp",
            display_name="PostgreSQL MCP Server",
            audience="mcp://postgres.internal",
            auth_dialect="bearer-scoped-jwt",
            token_ttl_seconds=180,
            allowed_tenants=frozenset({"*"}),
            require_actor_claim=True,
            downstream_scope_map={
                "mcp:db:query": "pg:read_only",
                "mcp:db:mutate": "pg:read_write",
            },
            tools={
                "run_select": McpToolSpec(
                    tool_name="run_select",
                    required_scopes=frozenset({"mcp:db:query"}),
                    min_clearance=2,
                    max_delegation_depth=2,
                    risk_tier="medium",
                ),
                "execute_migration": McpToolSpec(
                    tool_name="execute_migration",
                    required_scopes=frozenset({"mcp:db:query", "mcp:db:mutate"}),
                    min_clearance=3,
                    max_delegation_depth=1,
                    risk_tier="critical",
                ),
            },
        ),
        McpServerSpec(
            server_id="filesystem-mcp",
            display_name="Workspace Filesystem MCP Server",
            audience="mcp://filesystem.internal",
            auth_dialect="mtls-cnf-jwt",
            token_ttl_seconds=240,
            allowed_tenants=frozenset({"*"}),
            require_actor_claim=True,
            downstream_scope_map={
                "mcp:fs:read": "fs:workspace:read",
                "mcp:fs:write": "fs:workspace:write",
            },
            tools={
                "list_dir": McpToolSpec(
                    tool_name="list_dir",
                    required_scopes=frozenset({"mcp:fs:read"}),
                    min_clearance=1,
                    max_delegation_depth=3,
                    risk_tier="low",
                ),
                "patch_file": McpToolSpec(
                    tool_name="patch_file",
                    required_scopes=frozenset({"mcp:fs:read", "mcp:fs:write"}),
                    min_clearance=2,
                    max_delegation_depth=2,
                    risk_tier="high",
                ),
            },
        ),
        McpServerSpec(
            server_id="aws-infra-mcp",
            display_name="Cloud Deploy MCP Server",
            audience="mcp://aws-infra.internal",
            auth_dialect="header-api-claims",
            token_ttl_seconds=120,
            allowed_tenants=frozenset({"acme-prod", "contoso-prod", "default"}),
            require_actor_claim=True,
            downstream_scope_map={
                "mcp:cloud:deploy": "infra:ecs:deploy",
            },
            tools={
                "deploy_service": McpToolSpec(
                    tool_name="deploy_service",
                    required_scopes=frozenset({"mcp:cloud:deploy"}),
                    min_clearance=4,
                    max_delegation_depth=1,
                    risk_tier="critical",
                ),
            },
        ),
    ]

    vendor_secrets = {
        "okta": "dev-okta-hs256-secret",
        "entra": "dev-entra-hs256-secret",
        "keycloak": "dev-keycloak-hs256-secret",
        "auth0": "dev-auth0-hs256-secret",
    }

    return IdentityBroker(
        adapters=VendorAdapterRegistry(vendors),
        policy=BrokerPolicyEngine(servers, signing_secret=broker_secret),
        vendor_secrets=vendor_secrets,
        audit=AuditLogger(log_path=audit_log_path),
    )
