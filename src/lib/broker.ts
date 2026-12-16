import type {
  ActorNode,
  AgentPrincipal,
  ExchangeDecision,
  InteropMatrixRow,
  McpServerSpec,
  VendorId,
  VendorProfile,
} from "./types";

export const VENDOR_PROFILES: Record<VendorId, VendorProfile> = {
  okta: {
    vendor_id: "okta",
    display_name: "Okta Workforce Identity",
    issuer: "https://corp.okta.com/oauth2/default",
    audience: "api://agent-broker",
    supports_rfc8693_act: true,
    scope_map: {
      "code.read": ["mcp:git:read", "mcp:fs:read"],
      "code.write": ["mcp:git:pr", "mcp:fs:write"],
      "db.readonly": ["mcp:db:query"],
      "db.admin": ["mcp:db:query", "mcp:db:mutate"],
      "slack.notify": ["mcp:slack:post"],
      "infra.deploy": ["mcp:cloud:deploy"],
    },
    role_map: {
      Engineering: ["mcp:git:read", "mcp:fs:read"],
      PlatformAdmin: ["mcp:cloud:deploy", "mcp:db:query"],
    },
    role_clearance: { Engineering: 2, PlatformAdmin: 4 },
  },
  entra: {
    vendor_id: "entra",
    display_name: "Microsoft Entra ID",
    issuer: "https://login.microsoftonline.com/contoso-tenant/v2.0",
    audience: "api://agent-broker",
    supports_rfc8693_act: true,
    scope_map: {
      "Files.Read": ["mcp:fs:read"],
      "Files.ReadWrite": ["mcp:fs:read", "mcp:fs:write"],
      "Repositories.Read": ["mcp:git:read"],
      "Repositories.PullRequest": ["mcp:git:pr"],
      "SQL.Read": ["mcp:db:query"],
      "SQL.Write": ["mcp:db:mutate"],
      "ChannelMessage.Send": ["mcp:slack:post"],
    },
    role_map: {
      "Agent.Operator": ["mcp:git:read", "mcp:db:query"],
      "Cloud.ReleaseManager": ["mcp:cloud:deploy"],
    },
    role_clearance: { "Agent.Operator": 2, "Cloud.ReleaseManager": 4 },
  },
  keycloak: {
    vendor_id: "keycloak",
    display_name: "Keycloak Enterprise OIDC",
    issuer: "https://sso.internal.example/realms/agents",
    audience: "api://agent-broker",
    supports_rfc8693_act: true,
    scope_map: {
      "git:read": ["mcp:git:read"],
      "git:pr": ["mcp:git:pr"],
      "fs:read": ["mcp:fs:read"],
      "fs:write": ["mcp:fs:write"],
      "pg:select": ["mcp:db:query"],
      "pg:dml": ["mcp:db:mutate"],
      "chat:post": ["mcp:slack:post"],
    },
    role_map: {
      "mcp-reader": ["mcp:git:read", "mcp:fs:read", "mcp:db:query"],
      "mcp-deployer": ["mcp:cloud:deploy"],
    },
    role_clearance: { "mcp-reader": 2, "mcp-deployer": 4 },
  },
  auth0: {
    vendor_id: "auth0",
    display_name: "Auth0 AI Agents",
    issuer: "https://acme-ai.us.auth0.com/",
    audience: "api://agent-broker",
    supports_rfc8693_act: false,
    scope_map: {
      "read:repos": ["mcp:git:read"],
      "write:pull_requests": ["mcp:git:pr"],
      "read:files": ["mcp:fs:read"],
      "write:files": ["mcp:fs:write"],
      "query:postgres": ["mcp:db:query"],
      "post:messages": ["mcp:slack:post"],
    },
    role_map: {
      developer: ["mcp:git:read", "mcp:fs:read"],
      sre: ["mcp:cloud:deploy", "mcp:db:query"],
    },
    role_clearance: { developer: 2, sre: 3 },
  },
};

export const MCP_SERVERS: Record<string, McpServerSpec> = {
  "github-mcp": {
    server_id: "github-mcp",
    display_name: "GitHub MCP Server",
    audience: "mcp://github.internal",
    auth_dialect: "oauth-token-exchange",
    token_ttl_seconds: 300,
    allowed_tenants: ["*"],
    require_actor_claim: true,
    downstream_scope_map: {
      "mcp:git:read": "repo:contents:read",
      "mcp:git:pr": "repo:pull_requests:write",
    },
    tools: {
      read_file: {
        tool_name: "read_file",
        required_scopes: ["mcp:git:read"],
        min_clearance: 1,
        max_delegation_depth: 3,
        risk_tier: "low",
      },
      open_pull_request: {
        tool_name: "open_pull_request",
        required_scopes: ["mcp:git:read", "mcp:git:pr"],
        min_clearance: 2,
        max_delegation_depth: 2,
        risk_tier: "high",
      },
    },
  },
  "postgres-mcp": {
    server_id: "postgres-mcp",
    display_name: "PostgreSQL MCP Server",
    audience: "mcp://postgres.internal",
    auth_dialect: "bearer-scoped-jwt",
    token_ttl_seconds: 180,
    allowed_tenants: ["*"],
    require_actor_claim: true,
    downstream_scope_map: {
      "mcp:db:query": "pg:read_only",
      "mcp:db:mutate": "pg:read_write",
    },
    tools: {
      run_select: {
        tool_name: "run_select",
        required_scopes: ["mcp:db:query"],
        min_clearance: 2,
        max_delegation_depth: 2,
        risk_tier: "medium",
      },
      execute_migration: {
        tool_name: "execute_migration",
        required_scopes: ["mcp:db:query", "mcp:db:mutate"],
        min_clearance: 3,
        max_delegation_depth: 1,
        risk_tier: "critical",
      },
    },
  },
  "filesystem-mcp": {
    server_id: "filesystem-mcp",
    display_name: "Workspace Filesystem MCP Server",
    audience: "mcp://filesystem.internal",
    auth_dialect: "mtls-cnf-jwt",
    token_ttl_seconds: 240,
    allowed_tenants: ["*"],
    require_actor_claim: true,
    downstream_scope_map: {
      "mcp:fs:read": "fs:workspace:read",
      "mcp:fs:write": "fs:workspace:write",
    },
    tools: {
      list_dir: {
        tool_name: "list_dir",
        required_scopes: ["mcp:fs:read"],
        min_clearance: 1,
        max_delegation_depth: 3,
        risk_tier: "low",
      },
      patch_file: {
        tool_name: "patch_file",
        required_scopes: ["mcp:fs:read", "mcp:fs:write"],
        min_clearance: 2,
        max_delegation_depth: 2,
        risk_tier: "high",
      },
    },
  },
  "aws-infra-mcp": {
    server_id: "aws-infra-mcp",
    display_name: "Cloud Deploy MCP Server",
    audience: "mcp://aws-infra.internal",
    auth_dialect: "header-api-claims",
    token_ttl_seconds: 120,
    allowed_tenants: ["acme-prod", "contoso-prod", "default"],
    require_actor_claim: true,
    downstream_scope_map: {
      "mcp:cloud:deploy": "infra:ecs:deploy",
    },
    tools: {
      deploy_service: {
        tool_name: "deploy_service",
        required_scopes: ["mcp:cloud:deploy"],
        min_clearance: 4,
        max_delegation_depth: 1,
        risk_tier: "critical",
      },
    },
  },
};

export interface SampleVendorPayload {
  vendor: VendorId;
  label: string;
  claims: Record<string, unknown>;
}

export const SAMPLE_PAYLOADS: Record<VendorId, SampleVendorPayload> = {
  okta: {
    vendor: "okta",
    label: "Okta Workforce (Engineering + Code Write)",
    claims: {
      sub: "user:alice@acme.io",
      email: "alice@acme.io",
      org_id: "acme-prod",
      scp: ["code.read", "code.write", "db.admin"],
      groups: ["Engineering"],
      agent_id: "planner-agent",
      act: {
        sub: "agent:planner-01",
        client_id: "planner-agent",
        vendor: "okta",
      },
    },
  },
  entra: {
    vendor: "entra",
    label: "Microsoft Entra ID (2-Hop Agent Chain)",
    claims: {
      sub: "user:bob@contoso.com",
      preferred_username: "bob@contoso.com",
      tid: "contoso-prod",
      scp: "SQL.Read SQL.Write Repositories.Read",
      roles: ["Agent.Operator", "Cloud.ReleaseManager"],
      azp: "sql-worker-subagent",
      act: {
        sub: "agent:orchestrator",
        client_id: "orchestrator-v2",
        act: {
          sub: "agent:sql-worker",
          client_id: "sql-worker-subagent",
        },
      },
    },
  },
  keycloak: {
    vendor: "keycloak",
    label: "Keycloak Enterprise (Reader + Deployer)",
    claims: {
      sub: "user:carol@internal.example",
      tenant: "acme-prod",
      scope: "pg:select git:read fs:read",
      realm_access: { roles: ["mcp-reader", "mcp-deployer"] },
      azp: "release-copilot",
    },
  },
  auth0: {
    vendor: "auth0",
    label: "Auth0 AI Agents (No RFC 8693 act claim)",
    claims: {
      sub: "auth0|dev-42",
      org_id: "acme-prod",
      permissions: ["read:files", "write:files", "read:repos"],
      "https://acme-ai.example/roles": ["developer"],
      agent_id: "patch-bot",
      delegated_by: "auth0|dev-42",
    },
  },
};

function readStringTokens(val: unknown): string[] {
  if (typeof val === "string") {
    return val
      .split(/\s+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (Array.isArray(val)) {
    return val.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
  }
  return [];
}

function extractActorChain(claims: Record<string, unknown>): ActorNode[] {
  const chain: ActorNode[] = [];
  let cursor = claims.act as Record<string, unknown> | undefined;
  let guard = 0;
  while (cursor && typeof cursor === "object" && guard < 16) {
    if (typeof cursor.sub === "string" && cursor.sub) {
      chain.push({
        sub: cursor.sub,
        client_id:
          typeof cursor.client_id === "string"
            ? cursor.client_id
            : typeof cursor.azp === "string"
              ? cursor.azp
              : undefined,
        vendor: typeof cursor.vendor === "string" ? cursor.vendor : undefined,
      });
    }
    cursor = cursor.act as Record<string, unknown> | undefined;
    guard += 1;
  }
  return chain;
}

export function normalizeClaims(
  vendorId: VendorId,
  claims: Record<string, unknown>,
  overrideDepth?: number
): AgentPrincipal {
  const profile = VENDOR_PROFILES[vendorId];

  const rawScopes: string[] = [
    ...readStringTokens(claims.scp),
    ...readStringTokens(claims.scope),
    ...readStringTokens(claims.permissions),
  ];

  const realmAccess = claims.realm_access as Record<string, unknown> | undefined;
  const rawRoles: string[] = [
    ...readStringTokens(claims.groups),
    ...readStringTokens(claims.roles),
    ...readStringTokens(realmAccess?.roles),
    ...readStringTokens(claims["https://acme-ai.example/roles"]),
  ];

  const canonicalSet = new Set<string>();
  for (const s of rawScopes) {
    if (s.startsWith("mcp:")) {
      canonicalSet.add(s);
    } else if (profile.scope_map[s]) {
      for (const mapped of profile.scope_map[s]) {
        canonicalSet.add(mapped);
      }
    }
  }
  for (const r of rawRoles) {
    if (profile.role_map[r]) {
      for (const mapped of profile.role_map[r]) {
        canonicalSet.add(mapped);
      }
    }
  }

  let actorChain = extractActorChain(claims);
  if (actorChain.length === 0 && typeof claims.delegated_by === "string") {
    const fallbackAgent =
      typeof claims.agent_id === "string" ? claims.agent_id : "agent-unknown";
    actorChain = [
      {
        sub: `agent:${fallbackAgent}`,
        client_id: fallbackAgent,
        vendor: vendorId,
      },
    ];
  }

  const agentId =
    (typeof claims.agent_id === "string" && claims.agent_id) ||
    (typeof claims.azp === "string" && claims.azp) ||
    actorChain[actorChain.length - 1]?.client_id ||
    null;

  let clearance = 1;
  for (const r of rawRoles) {
    clearance = Math.max(clearance, profile.role_clearance[r] ?? 1);
  }

  const tenantId =
    (typeof claims.org_id === "string" && claims.org_id) ||
    (typeof claims.tid === "string" && claims.tid) ||
    (typeof claims.tenant === "string" && claims.tenant) ||
    "default";

  const baseDepth =
    actorChain.length > 0 ? actorChain.length : agentId ? 1 : 0;

  return {
    sub: typeof claims.sub === "string" ? claims.sub : "user:anonymous",
    email:
      typeof claims.email === "string"
        ? claims.email
        : typeof claims.preferred_username === "string"
          ? claims.preferred_username
          : undefined,
    tenant_id: tenantId,
    vendor: vendorId,
    issuer: profile.issuer,
    agent_id: agentId,
    delegation_depth: overrideDepth ?? baseDepth,
    actor_chain: actorChain,
    canonical_scopes: Array.from(canonicalSet).sort(),
    denied_scopes: [],
    roles: rawRoles,
    clearance_level: clearance,
  };
}

export function evaluateExchange(
  principal: AgentPrincipal,
  targetServerId: string,
  toolName: string
): ExchangeDecision {
  const server = MCP_SERVERS[targetServerId];
  if (!server) {
    return {
      allowed: false,
      reason: `Unknown target MCP server: ${targetServerId}`,
      target_server: targetServerId,
      tool_name: toolName,
      principal,
      granted_canonical_scopes: [],
      granted_downstream_scopes: [],
      missing_scopes: [],
      mcp_token_claims: null,
      expires_in: 0,
    };
  }

  const tool = server.tools[toolName];
  if (!tool) {
    return {
      allowed: false,
      reason: `Tool '${toolName}' is not registered on ${targetServerId}`,
      target_server: targetServerId,
      tool_name: toolName,
      principal,
      granted_canonical_scopes: [],
      granted_downstream_scopes: [],
      missing_scopes: [],
      mcp_token_claims: null,
      expires_in: 0,
    };
  }

  if (
    !server.allowed_tenants.includes("*") &&
    !server.allowed_tenants.includes(principal.tenant_id)
  ) {
    return {
      allowed: false,
      reason: `Tenant '${principal.tenant_id}' is not allowed on ${server.server_id}`,
      target_server: targetServerId,
      tool_name: toolName,
      principal,
      granted_canonical_scopes: [],
      granted_downstream_scopes: [],
      missing_scopes: [],
      mcp_token_claims: null,
      expires_in: 0,
    };
  }

  if (principal.delegation_depth > tool.max_delegation_depth) {
    return {
      allowed: false,
      reason: `Delegation depth ${principal.delegation_depth} exceeds tool max_delegation_depth=${tool.max_delegation_depth}`,
      target_server: targetServerId,
      tool_name: toolName,
      principal,
      granted_canonical_scopes: [],
      granted_downstream_scopes: [],
      missing_scopes: [],
      mcp_token_claims: null,
      expires_in: 0,
    };
  }

  if (principal.clearance_level < tool.min_clearance) {
    return {
      allowed: false,
      reason: `Clearance level ${principal.clearance_level} below required min_clearance=${tool.min_clearance}`,
      target_server: targetServerId,
      tool_name: toolName,
      principal,
      granted_canonical_scopes: [],
      granted_downstream_scopes: [],
      missing_scopes: [],
      mcp_token_claims: null,
      expires_in: 0,
    };
  }

  const missing = tool.required_scopes.filter(
    (s) => !principal.canonical_scopes.includes(s)
  );
  if (missing.length > 0) {
    return {
      allowed: false,
      reason: `Missing required canonical MCP permissions: ${missing.join(", ")}`,
      target_server: targetServerId,
      tool_name: toolName,
      principal,
      granted_canonical_scopes: [],
      granted_downstream_scopes: [],
      missing_scopes: missing,
      mcp_token_claims: null,
      expires_in: 0,
    };
  }

  const downstream = Array.from(
    new Set(
      tool.required_scopes
        .map((s) => server.downstream_scope_map[s])
        .filter(Boolean)
    )
  );

  const now = Math.floor(Date.now() / 1000);
  const tokenClaims: Record<string, unknown> = {
    iss: "https://broker.oidc-agents.local",
    sub: principal.sub,
    aud: server.audience,
    iat: now,
    exp: now + server.token_ttl_seconds,
    tid: principal.tenant_id,
    scope: downstream.join(" "),
    mcp_server: server.server_id,
    mcp_tool: tool.tool_name,
    auth_dialect: server.auth_dialect,
    source_vendor: principal.vendor,
    delegation_depth: principal.delegation_depth,
    act: {
      sub: principal.agent_id ? `agent:${principal.agent_id}` : "agent:unknown",
      act: {
        sub: "broker:oidc-agent-broker",
        vendor: "broker",
      },
    },
  };

  return {
    allowed: true,
    reason: "Authorized and exchanged into least-privilege MCP token",
    target_server: targetServerId,
    tool_name: toolName,
    principal,
    granted_canonical_scopes: [...tool.required_scopes].sort(),
    granted_downstream_scopes: downstream,
    missing_scopes: [],
    mcp_token_claims: tokenClaims,
    expires_in: server.token_ttl_seconds,
  };
}

export function buildInteropMatrix(): InteropMatrixRow[] {
  const rows: InteropMatrixRow[] = [];
  for (const vendor of Object.values(VENDOR_PROFILES)) {
    const vendorUniverse = new Set<string>([
      ...Object.values(vendor.scope_map).flat(),
      ...Object.values(vendor.role_map).flat(),
    ]);
    for (const server of Object.values(MCP_SERVERS)) {
      const requiredScopes = Object.values(server.tools).flatMap(
        (t) => t.required_scopes
      );
      const unmapped = requiredScopes.filter((s) => !vendorUniverse.has(s));

      if (!vendor.supports_rfc8693_act) {
        rows.push({
          vendor_id: vendor.vendor_id,
          vendor_name: vendor.display_name,
          server_id: server.server_id,
          server_name: server.display_name,
          status: "broker-bridged",
          notes:
            "Missing native RFC 8693 'act' claim; broker synthesizes actor chain.",
        });
      } else if (unmapped.length > 0) {
        rows.push({
          vendor_id: vendor.vendor_id,
          vendor_name: vendor.display_name,
          server_id: server.server_id,
          server_name: server.display_name,
          status: "broker-bridged",
          notes: `Missing default scope mapping for ${Array.from(new Set(unmapped)).join(", ")}.`,
        });
      } else {
        rows.push({
          vendor_id: vendor.vendor_id,
          vendor_name: vendor.display_name,
          server_id: server.server_id,
          server_name: server.display_name,
          status: "compatible",
          notes: "Full claim normalization & RFC 8693 actor chain verified.",
        });
      }
    }
  }
  return rows;
}
