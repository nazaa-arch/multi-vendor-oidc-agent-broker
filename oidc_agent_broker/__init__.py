"""Multi-Vendor OIDC-for-Agents Identity Broker package."""

from .adapters import VendorAdapterRegistry
from .audit import AuditLogger, evaluate_interop_matrix
from .broker import IdentityBroker, create_default_broker
from .models import (
    ActorNode,
    AgentPrincipal,
    AuditEvent,
    ExchangeDecision,
    ExchangeRequest,
    InteropIssue,
    InteropReport,
    McpServerSpec,
    McpToolSpec,
    VendorProfile,
)
from .policy import BrokerPolicyEngine
from .tokens import (
    TokenError,
    build_nested_act_claim,
    decode_unverified_jwt,
    extract_actor_chain,
    sign_hs256_jwt,
    verify_hs256_jwt,
)

__all__ = [
    "ActorNode",
    "AgentPrincipal",
    "AuditEvent",
    "AuditLogger",
    "BrokerPolicyEngine",
    "ExchangeDecision",
    "ExchangeRequest",
    "IdentityBroker",
    "InteropIssue",
    "InteropReport",
    "McpServerSpec",
    "McpToolSpec",
    "TokenError",
    "VendorAdapterRegistry",
    "VendorProfile",
    "build_nested_act_claim",
    "create_default_broker",
    "decode_unverified_jwt",
    "evaluate_interop_matrix",
    "extract_actor_chain",
    "sign_hs256_jwt",
    "verify_hs256_jwt",
]
