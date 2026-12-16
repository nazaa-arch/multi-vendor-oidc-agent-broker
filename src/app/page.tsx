"use client";

import { useMemo, useState } from "react";
import {
  MCP_SERVERS,
  SAMPLE_PAYLOADS,
  VENDOR_PROFILES,
  buildInteropMatrix,
  evaluateExchange,
  normalizeClaims,
} from "@/lib/broker";
import type { VendorId } from "@/lib/types";

export default function HomePage() {
  const [vendorId, setVendorId] = useState<VendorId>("okta");
  const [serverId, setServerId] = useState<string>("github-mcp");
  const [toolName, setToolName] = useState<string>("open_pull_request");
  const [delegationDepth, setDelegationDepth] = useState<number>(1);

  const selectedServer = MCP_SERVERS[serverId];
  const toolKeys = Object.keys(selectedServer.tools);
  const activeTool = toolKeys.includes(toolName) ? toolName : toolKeys[0];

  const sample = SAMPLE_PAYLOADS[vendorId];

  const principal = useMemo(
    () => normalizeClaims(vendorId, sample.claims, delegationDepth),
    [vendorId, sample.claims, delegationDepth]
  );

  const decision = useMemo(
    () => evaluateExchange(principal, serverId, activeTool),
    [principal, serverId, activeTool]
  );

  const interopRows = useMemo(() => buildInteropMatrix(), []);

  function handleServerChange(nextServerId: string) {
    setServerId(nextServerId);
    const nextTools = Object.keys(MCP_SERVERS[nextServerId].tools);
    setToolName(nextTools[0]);
  }

  return (
    <div className="page-shell">
      <header className="site-header">
        <p className="eyebrow">OIDC-for-Agents &bull; RFC 8693 Token Exchange &bull; MCP</p>
        <h1>Multi-Vendor OIDC-for-Agents Identity Broker</h1>
        <p className="lead">
          Eliminate security fragmentation across heterogeneous IdPs (Okta, Microsoft Entra ID,
          Keycloak, Auth0) and external MCP servers by normalizing claims, enforcing agent delegation
          depth, and minting least-privilege downstream tokens.
        </p>
      </header>

      <main>
        <div className="grid-two">
          <section className="card" aria-labelledby="controls-heading">
            <h2 id="controls-heading">1. Upstream Identity &amp; Target MCP Server</h2>

            <div className="field">
              <label htmlFor="vendor-select">OIDC Identity Provider Dialect</label>
              <span id="vendor-hint" className="field-hint">
                Simulates vendor-specific claim shapes (scp, roles, realm_access, act).
              </span>
              <select
                id="vendor-select"
                aria-describedby="vendor-hint"
                value={vendorId}
                onChange={(e) => setVendorId(e.target.value as VendorId)}
              >
                {Object.values(VENDOR_PROFILES).map((vendor) => (
                  <option key={vendor.vendor_id} value={vendor.vendor_id}>
                    {vendor.display_name} ({vendor.vendor_id})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="server-select">Target External MCP Server</label>
              <span id="server-hint" className="field-hint">
                Each MCP server uses its own downstream auth dialect and scope vocabulary.
              </span>
              <select
                id="server-select"
                aria-describedby="server-hint"
                value={serverId}
                onChange={(e) => handleServerChange(e.target.value)}
              >
                {Object.values(MCP_SERVERS).map((srv) => (
                  <option key={srv.server_id} value={srv.server_id}>
                    {srv.display_name} ({srv.auth_dialect})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="tool-select">Requested MCP Tool</label>
              <select
                id="tool-select"
                value={activeTool}
                onChange={(e) => setToolName(e.target.value)}
              >
                {Object.values(selectedServer.tools).map((tool) => (
                  <option key={tool.tool_name} value={tool.tool_name}>
                    {tool.tool_name} (risk: {tool.risk_tier}, max depth: {tool.max_delegation_depth})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="depth-range">
                Agent Delegation Chain Depth: {delegationDepth} hop
                {delegationDepth === 1 ? "" : "s"}
              </label>
              <span id="depth-hint" className="field-hint">
                1 = direct agent, 2+ = orchestrator delegating to sub-agents.
              </span>
              <input
                id="depth-range"
                type="range"
                min={1}
                max={4}
                step={1}
                aria-describedby="depth-hint"
                value={delegationDepth}
                onChange={(e) => setDelegationDepth(Number(e.target.value))}
              />
            </div>

            <h3>Upstream Vendor Claims ({sample.label})</h3>
            <pre>{JSON.stringify(sample.claims, null, 2)}</pre>
          </section>

          <section className="card" aria-labelledby="decision-heading">
            <h2 id="decision-heading">2. Broker Normalization &amp; Token Exchange</h2>

            <div
              className={`status-banner ${decision.allowed ? "allowed" : "denied"}`}
              role="status"
              aria-live="polite"
            >
              <strong>{decision.allowed ? "ALLOWED" : "DENIED"}:</strong> {decision.reason}
            </div>

            <h3>Canonical AgentPrincipal</h3>
            <ul className="badge-list">
              <li className="badge">sub: {principal.sub}</li>
              <li className="badge">tenant: {principal.tenant_id}</li>
              <li className="badge">clearance: L{principal.clearance_level}</li>
              <li className="badge">depth: {principal.delegation_depth}</li>
            </ul>

            <h3>Normalized Canonical Permissions</h3>
            <ul className="badge-list">
              {principal.canonical_scopes.map((scope) => (
                <li key={scope} className="badge ok">
                  {scope}
                </li>
              ))}
            </ul>

            {decision.allowed ? (
              <>
                <h3>Downscoped MCP Token Scopes (TTL {decision.expires_in}s)</h3>
                <ul className="badge-list">
                  {decision.granted_downstream_scopes.map((scope) => (
                    <li key={scope} className="badge ok">
                      {scope}
                    </li>
                  ))}
                </ul>
                <h3>Minted MCP Token Claims</h3>
                <pre>{JSON.stringify(decision.mcp_token_claims, null, 2)}</pre>
              </>
            ) : (
              decision.missing_scopes.length > 0 && (
                <>
                  <h3>Missing Canonical Scopes</h3>
                  <ul className="badge-list">
                    {decision.missing_scopes.map((scope) => (
                      <li key={scope} className="badge bad">
                        {scope}
                      </li>
                    ))}
                  </ul>
                </>
              )
            )}
          </section>
        </div>

        <section className="card" aria-labelledby="matrix-heading">
          <h2 id="matrix-heading">3. Vendor &times; MCP Interoperability Matrix</h2>
          <div
            className="table-wrapper"
            tabIndex={0}
            role="region"
            aria-labelledby="matrix-caption"
          >
            <table>
              <caption id="matrix-caption">
                Multi-vendor OIDC dialect compatibility across registered MCP servers
              </caption>
              <thead>
                <tr>
                  <th scope="col">OIDC Vendor</th>
                  <th scope="col">MCP Server</th>
                  <th scope="col">Interop Status</th>
                  <th scope="col">Broker Diagnostic</th>
                </tr>
              </thead>
              <tbody>
                {interopRows.map((row) => (
                  <tr key={`${row.vendor_id}-${row.server_id}`}>
                    <th scope="row">{row.vendor_name}</th>
                    <td>{row.server_name}</td>
                    <td>
                      <span
                        className={`badge ${
                          row.status === "compatible"
                            ? "ok"
                            : row.status === "broker-bridged"
                              ? "warn"
                              : "bad"
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                    <td>{row.notes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}
