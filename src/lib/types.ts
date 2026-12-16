export type VendorId = "okta" | "entra" | "keycloak" | "auth0";

export interface ActorNode {
  sub: string;
  client_id?: string;
  vendor?: string;
}

export interface AgentPrincipal {
  sub: string;
  email?: string;
  tenant_id: string;
  vendor: VendorId;
  issuer: string;
  agent_id: string | null;
  delegation_depth: number;
  actor_chain: ActorNode[];
  canonical_scopes: string[];
  denied_scopes: string[];
  roles: string[];
  clearance_level: number;
}

export interface VendorProfile {
  vendor_id: VendorId;
  display_name: string;
  issuer: string;
  audience: string;
  supports_rfc8693_act: boolean;
  scope_map: Record<string, string[]>;
  role_map: Record<string, string[]>;
  role_clearance: Record<string, number>;
}

export interface McpToolSpec {
  tool_name: string;
  required_scopes: string[];
  min_clearance: number;
  max_delegation_depth: number;
  risk_tier: "low" | "medium" | "high" | "critical";
}

export interface McpServerSpec {
  server_id: string;
  display_name: string;
  audience: string;
  auth_dialect: string;
  token_ttl_seconds: number;
  allowed_tenants: string[];
  require_actor_claim: boolean;
  downstream_scope_map: Record<string, string>;
  tools: Record<string, McpToolSpec>;
}

export interface ExchangeDecision {
  allowed: boolean;
  reason: string;
  target_server: string;
  tool_name: string;
  principal: AgentPrincipal;
  granted_canonical_scopes: string[];
  granted_downstream_scopes: string[];
  missing_scopes: string[];
  mcp_token_claims: Record<string, unknown> | null;
  expires_in: number;
}

export interface InteropIssue {
  severity: "info" | "warning" | "error";
  vendor_id: VendorId;
  server_id: string;
  code: string;
  message: string;
}

export interface InteropMatrixRow {
  vendor_id: VendorId;
  vendor_name: string;
  server_id: string;
  server_name: string;
  status: "compatible" | "broker-bridged" | "blocked";
  notes: string;
}
