"""CLI entrypoint for Multi-Vendor OIDC-for-Agents Identity Broker."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .broker import create_default_broker
from .models import ExchangeRequest
from .server import run_server
from .tokens import TokenError


def _cmd_demo() -> int:
    broker = create_default_broker()

    print("=== Multi-Vendor OIDC-for-Agents Identity Broker Demo ===\n")

    scenarios: list[tuple[str, str, dict[str, Any], str, str]] = [
        (
            "1) Okta user + orchestrator -> GitHub MCP (open_pull_request)",
            "okta",
            {
                "sub": "user:alice@acme.io",
                "email": "alice@acme.io",
                "org_id": "acme-prod",
                "scp": ["code.read", "code.write", "db.admin"],
                "groups": ["Engineering"],
                "act": {
                    "sub": "agent:planner-01",
                    "client_id": "planner-agent",
                    "vendor": "okta",
                },
            },
            "github-mcp",
            "open_pull_request",
        ),
        (
            "2) Microsoft Entra ID chained sub-agent -> Postgres MCP (execute_migration - blocked by depth)",
            "entra",
            {
                "sub": "user:bob@contoso.com",
                "preferred_username": "bob@contoso.com",
                "tid": "contoso-prod",
                "scp": "SQL.Read SQL.Write",
                "roles": ["Agent.Operator", "Cloud.ReleaseManager"],
                "act": {
                    "sub": "agent:orchestrator",
                    "azp": "orchestrator-v2",
                    "act": {
                        "sub": "agent:sql-worker",
                        "azp": "sql-worker-subagent",
                    },
                },
            },
            "postgres-mcp",
            "execute_migration",
        ),
        (
            "3) Keycloak operator -> Postgres MCP (run_select)",
            "keycloak",
            {
                "sub": "user:carol@internal.example",
                "tenant": "acme-prod",
                "scope": "pg:select git:read",
                "realm_access": {"roles": ["mcp-reader"]},
                "azp": "data-analyst-agent",
            },
            "postgres-mcp",
            "run_select",
        ),
        (
            "4) Auth0 agent (no RFC 8693 act) -> Filesystem MCP (patch_file)",
            "auth0",
            {
                "sub": "auth0|dev-42",
                "org_id": "acme-prod",
                "permissions": ["read:files", "write:files"],
                "https://acme-ai.example/roles": ["developer"],
                "agent_id": "patch-bot",
                "delegated_by": "auth0|dev-42",
            },
            "filesystem-mcp",
            "patch_file",
        ),
    ]

    for title, vendor_id, claims, server_id, tool_name in scenarios:
        token = broker.mint_vendor_token(vendor_id, claims)
        decision = broker.exchange(
            ExchangeRequest(
                subject_token=token,
                target_server=server_id,
                tool_name=tool_name,
            )
        )
        print(title)
        print(f"  Allowed: {decision.allowed}")
        print(f"  Reason : {decision.reason}")
        if decision.principal:
            print(
                f"  Principal: vendor={decision.principal.vendor} "
                f"depth={decision.principal.delegation_depth} "
                f"clearance={decision.principal.clearance_level} "
                f"canonical={sorted(decision.principal.canonical_scopes)}"
            )
        if decision.allowed:
            print(
                f"  Downscoped MCP scopes: {list(decision.granted_downstream_scopes)} "
                f"(ttl={decision.expires_in}s)"
            )
        print()

    report = broker.interop_report()
    print(
        f"Interop Matrix: {report.compatible_pairs}/{report.pair_count} "
        f"vendor-server pairs fully compatible ({len(report.issues)} notes/warnings)."
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oidc-agent-broker",
        description="Multi-Vendor OIDC-for-Agents Identity Broker CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="Run multi-vendor OIDC-to-MCP demo")

    mint = subparsers.add_parser("mint-demo-token", help="Mint a signed vendor JWT")
    mint.add_argument("--vendor", required=True, choices=["okta", "entra", "keycloak", "auth0"])
    mint.add_argument("--sub", required=True)
    mint.add_argument("--tenant", default="acme-prod")
    mint.add_argument("--scopes", default="", help="Space-separated vendor scopes")
    mint.add_argument("--roles", default="", help="Space-separated vendor roles")
    mint.add_argument("--agent-id", default="demo-agent")

    norm = subparsers.add_parser("normalize", help="Verify and normalize a vendor JWT")
    norm.add_argument("--token", required=True)

    exch = subparsers.add_parser("exchange", help="Exchange vendor JWT for an MCP token")
    exch.add_argument("--token", required=True)
    exch.add_argument("--server", required=True)
    exch.add_argument("--tool", required=True)

    subparsers.add_parser("interop-check", help="Print vendor-to-MCP interop report")

    serve = subparsers.add_parser("serve", help="Start local HTTP JSON broker API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        return _cmd_demo()

    broker = create_default_broker()

    if args.command == "mint-demo-token":
        scopes = [s for s in args.scopes.split() if s]
        roles = [r for r in args.roles.split() if r]
        claims: dict[str, Any] = {
            "sub": args.sub,
            "act": {"sub": f"agent:{args.agent_id}", "client_id": args.agent_id},
        }
        if args.vendor == "okta":
            claims["org_id"] = args.tenant
            claims["scp"] = scopes
            claims["groups"] = roles
            claims["agent_id"] = args.agent_id
        elif args.vendor == "entra":
            claims["tid"] = args.tenant
            claims["scp"] = " ".join(scopes)
            claims["roles"] = roles
            claims["azp"] = args.agent_id
        elif args.vendor == "keycloak":
            claims["tenant"] = args.tenant
            claims["scope"] = " ".join(scopes)
            claims["realm_access"] = {"roles": roles}
            claims["azp"] = args.agent_id
        elif args.vendor == "auth0":
            claims["org_id"] = args.tenant
            claims["permissions"] = scopes
            claims["https://acme-ai.example/roles"] = roles
            claims["agent_id"] = args.agent_id
            claims.pop("act", None)
            claims["delegated_by"] = args.sub
        print(broker.mint_vendor_token(args.vendor, claims))
        return 0

    if args.command == "normalize":
        try:
            principal = broker.verify_and_normalize(args.token)
        except TokenError as exc:
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(principal.to_dict(), indent=2))
        return 0

    if args.command == "exchange":
        decision = broker.exchange(
            ExchangeRequest(
                subject_token=args.token,
                target_server=args.server,
                tool_name=args.tool,
            )
        )
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 2

    if args.command == "interop-check":
        print(json.dumps(broker.interop_report().to_dict(), indent=2))
        return 0

    if args.command == "serve":
        server = run_server(host=args.host, port=args.port, broker=broker)
        print(f"OIDC Agent Broker listening on http://{args.host}:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
