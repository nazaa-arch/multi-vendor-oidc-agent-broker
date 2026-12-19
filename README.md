# Multi-Vendor OIDC-for-Agents Identity Broker

[![CI](https://github.com/nazaa-arch/multi-vendor-oidc-agent-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/multi-vendor-oidc-agent-broker/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A zero-dependency Python identity broker and TypeScript / Next.js interactive console that normalizes heterogeneous OIDC-for-Agents vendor tokens (**Okta**, **Microsoft Entra ID**, **Keycloak**, **Auth0**) into a canonical permission model and exchanges them into **least-privilege, short-lived tokens for external MCP servers**.

Built to address the fragmentation highlighted across 32 AI agent security implementations evaluated by the OpenID Foundation & Gartner: instead of wiring custom auth dialects and over-privileged user tokens into every MCP server, agents present their upstream IdP token to a single broker that enforces delegation depth, clearance, tenant isolation, and RFC 8693 `act` chains.

## Key Features

- **Multi-Vendor OIDC Claim Normalization**: Translates diverse claim shapes (`scp`, `scope`, `permissions`, `groups`, `roles`, `realm_access.roles`, custom namespaced claims, and RFC 8693 `act` chains) into a canonical `AgentPrincipal`.
- **Least-Privilege RFC 8693-Style Token Exchange**: Downscopes broad upstream user tokens to only the minimal downstream scopes required by a specific `(mcp_server, tool_name)` invocation.
- **Agent Delegation Depth & Clearance Controls**: Enforces `max_delegation_depth` per MCP tool (e.g., blocking deeply chained sub-agents from executing critical database migrations or cloud deploys) and `min_clearance` / tenant allowlists.
- **Interoperability Matrix & Fragmentation Diagnostics**: Audits registered OIDC vendor profiles against MCP server requirements (`MISSING_RFC8693_ACT`, `UNMAPPED_SERVER_SCOPE`, `UNPROVISIONED_VENDOR_SCOPE`).
- **Zero-Dependency Python Core + HTTP Server + CLI**: Built strictly on the Python standard library (`hmac`, `hashlib`, `json`, `http.server`, `argparse`, `unittest`).
- **TypeScript / Next.js Interactive Console**: Starter dashboard (`src/app/page.tsx` & `src/lib/broker.ts`) mirroring the Python normalization, policy engine, and interoperability matrix.

## Architecture

```text
+-----------------------+        +------------------------------------+        +-------------------------+
| Upstream OIDC Vendors |        |    OIDC-for-Agents Identity Broker |        | Heterogeneous MCP       |
| - Okta                |  JWT   | 1. Verify signature, iss, aud, exp |  JWT   | - github-mcp (OAuth)    |
| - Microsoft Entra ID  +------->+ 2. Normalize claims & `act` chain  +------->+ - postgres-mcp (Bearer) |
| - Keycloak            |        | 3. Enforce depth/clearance/tenant  |        | - filesystem-mcp (mTLS) |
| - Auth0               |        | 4. Mint minimal-scope MCP token    |        | - aws-infra-mcp (Header)|
+-----------------------+        +------------------------------------+        +-------------------------+
                                                    |
                                                    v
                                         JSONL Audit Trail &
                                         Interop Matrix Check
```

## Quick Start (Python)

No `pip install` is required—only Python 3.10+.

```bash
# Run the built-in multi-vendor OIDC -> MCP demonstration
python -m oidc_agent_broker demo

# Mint a sample Okta vendor JWT
python -m oidc_agent_broker mint-demo-token --vendor okta --sub user:alice@acme.io --scopes "code.read code.write" --roles Engineering

# Exchange a vendor token for a least-privilege GitHub MCP token
python -m oidc_agent_broker exchange --token "<JWT>" --server github-mcp --tool open_pull_request

# Run the multi-vendor interoperability report
python -m oidc_agent_broker interop-check

# Start the local JSON HTTP broker API (http://127.0.0.1:8787)
python -m oidc_agent_broker serve --port 8787
```

### HTTP API Endpoints (`serve`)

- `GET /health` — Health check and registered vendors/servers
- `GET /v1/vendors` — List OIDC vendor profiles
- `GET /v1/servers` — List MCP server specifications
- `GET /v1/interop-report` — Multi-vendor compatibility matrix
- `GET /v1/audit` — In-memory audit log of token exchanges
- `POST /v1/normalize` — Verify and normalize `subject_token` (or simulate `claims`)
- `POST /v1/exchange` — Authorize `(subject_token, target_server, tool_name)` and mint a downscoped MCP token

## Quick Start (TypeScript / Next.js Console)

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to interactively switch OIDC vendor dialects, adjust agent delegation chain depth, inspect minted MCP claims, and review the vendor-by-MCP interoperability matrix.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
