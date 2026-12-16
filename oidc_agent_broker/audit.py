"""Structured audit logging and multi-vendor MCP interoperability diagnostics."""

from __future__ import annotations

import json
import time
from pathlib import Path

from .models import (
    AuditEvent,
    ExchangeDecision,
    InteropIssue,
    InteropReport,
    McpServerSpec,
    VendorProfile,
)


class AuditLogger:
    """In-memory and optional JSONL audit log for brokered agent exchanges."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._events: list[AuditEvent] = []
        self._log_path = Path(log_path) if log_path is not None else None

    def record_exchange(
        self,
        decision: ExchangeDecision,
        *,
        timestamp: float | None = None,
    ) -> AuditEvent:
        principal = decision.principal
        event = AuditEvent(
            timestamp=time.time() if timestamp is None else timestamp,
            event_type="token_exchange",
            allowed=decision.allowed,
            vendor=principal.vendor if principal else None,
            sub=principal.sub if principal else None,
            agent_id=principal.agent_id if principal else None,
            delegation_depth=principal.delegation_depth if principal else None,
            target_server=decision.target_server,
            tool_name=decision.tool_name,
            granted_scopes=tuple(sorted(decision.granted_canonical_scopes)),
            reason=decision.reason,
            correlation_id=decision.correlation_id,
        )
        self._events.append(event)
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")
        return event

    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def clear(self) -> None:
        self._events.clear()


def evaluate_interop_matrix(
    vendors: list[VendorProfile],
    servers: list[McpServerSpec],
) -> InteropReport:
    """Detect fragmentation gaps across vendor OIDC dialects and MCP servers."""
    issues: list[InteropIssue] = []
    compatible_pairs = 0

    for vendor in vendors:
        vendor_canonical_universe: set[str] = set()
        for targets in vendor.scope_map.values():
            vendor_canonical_universe.update(targets)
        for targets in vendor.role_map.values():
            vendor_canonical_universe.update(targets)

        for server in servers:
            pair_has_blocker = False

            if server.require_actor_claim and not vendor.supports_rfc8693_act:
                pair_has_blocker = True
                issues.append(
                    InteropIssue(
                        severity="warning",
                        vendor_id=vendor.vendor_id,
                        server_id=server.server_id,
                        code="MISSING_RFC8693_ACT",
                        message=(
                            f"{vendor.display_name} does not emit RFC 8693 'act' "
                            f"claims; broker must synthesize actor chain for "
                            f"{server.display_name}."
                        ),
                    )
                )

            for tool in server.tools.values():
                for req_scope in sorted(tool.required_scopes):
                    if req_scope not in server.downstream_scope_map:
                        pair_has_blocker = True
                        issues.append(
                            InteropIssue(
                                severity="error",
                                vendor_id=vendor.vendor_id,
                                server_id=server.server_id,
                                code="UNMAPPED_SERVER_SCOPE",
                                message=(
                                    f"Tool {tool.tool_name!r} requires {req_scope!r} "
                                    f"which has no downstream mapping on {server.server_id}."
                                ),
                            )
                        )
                    # Check if vendor can ever supply this canonical scope
                    domain_wildcard = ":".join(req_scope.split(":")[:2]) + ":*"
                    if (
                        req_scope not in vendor_canonical_universe
                        and domain_wildcard not in vendor_canonical_universe
                        and "mcp:*:*" not in vendor_canonical_universe
                    ):
                        issues.append(
                            InteropIssue(
                                severity="info",
                                vendor_id=vendor.vendor_id,
                                server_id=server.server_id,
                                code="UNPROVISIONED_VENDOR_SCOPE",
                                message=(
                                    f"{vendor.display_name} has no default mapping "
                                    f"to canonical scope {req_scope!r} needed by "
                                    f"{server.server_id}:{tool.tool_name}."
                                ),
                            )
                        )

            if not pair_has_blocker:
                compatible_pairs += 1

    return InteropReport(
        vendor_count=len(vendors),
        server_count=len(servers),
        pair_count=len(vendors) * len(servers),
        compatible_pairs=compatible_pairs,
        issues=tuple(issues),
    )
