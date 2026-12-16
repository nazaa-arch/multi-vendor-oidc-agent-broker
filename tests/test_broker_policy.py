import json
import tempfile
import unittest
from pathlib import Path

from oidc_agent_broker.broker import create_default_broker
from oidc_agent_broker.models import ExchangeRequest
from oidc_agent_broker.tokens import verify_hs256_jwt


class TestBrokerPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.broker_secret = "test-broker-secret"
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.audit_path = Path(self.tmp_dir.name) / "audit.jsonl"
        self.broker = create_default_broker(
            broker_secret=self.broker_secret,
            audit_log_path=str(self.audit_path),
        )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_least_privilege_downscoping_and_verified_mcp_token(self) -> None:
        now = 1_800_000_000.0
        # Upstream user holds broad db + cloud + git scopes, but requests only github read_file
        token = self.broker.mint_vendor_token(
            "okta",
            {
                "sub": "user:alice@acme.io",
                "org_id": "acme-prod",
                "scp": ["code.read", "code.write", "db.admin", "infra.deploy"],
                "groups": ["PlatformAdmin"],
                "act": {"sub": "agent:reader", "client_id": "reader-bot"},
            },
            now=now,
        )

        decision = self.broker.exchange(
            ExchangeRequest(
                subject_token=token,
                target_server="github-mcp",
                tool_name="read_file",
                correlation_id="corr-123",
            ),
            now=now,
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.granted_downstream_scopes, ("repo:contents:read",))
        self.assertIsNotNone(decision.mcp_access_token)

        claims = verify_hs256_jwt(
            decision.mcp_access_token or "",
            self.broker_secret,
            expected_issuer=self.broker.policy.broker_issuer,
            expected_audience="mcp://github.internal",
            now=now + 10,
        )
        self.assertEqual(claims["scope"], "repo:contents:read")
        self.assertEqual(claims["mcp_tool"], "read_file")
        self.assertEqual(claims["act"]["sub"], "agent:reader")
        self.assertEqual(claims["act"]["act"]["sub"], "broker:oidc-agent-broker")

        # Audit log persisted
        lines = self.audit_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)
        entry = json.loads(lines[0])
        self.assertTrue(entry["allowed"])
        self.assertEqual(entry["correlation_id"], "corr-123")

    def test_denies_excessive_delegation_depth(self) -> None:
        token = self.broker.mint_vendor_token(
            "entra",
            {
                "sub": "user:bob@contoso.com",
                "tid": "contoso-prod",
                "scp": "SQL.Read SQL.Write",
                "roles": ["Cloud.ReleaseManager"],
                "act": {
                    "sub": "agent:orch",
                    "act": {"sub": "agent:sub", "client_id": "sub"},
                },
            },
        )
        decision = self.broker.exchange(
            ExchangeRequest(
                subject_token=token,
                target_server="postgres-mcp",
                tool_name="execute_migration",
            )
        )
        self.assertFalse(decision.allowed)
        self.assertIn("Delegation depth 2 exceeds", decision.reason)

    def test_denies_insufficient_clearance_and_wrong_tenant(self) -> None:
        low_clearance = self.broker.mint_vendor_token(
            "okta",
            {
                "sub": "user:intern@acme.io",
                "org_id": "acme-prod",
                "scp": ["infra.deploy"],
                "groups": ["Engineering"],
                "act": {"sub": "agent:cli", "client_id": "cli"},
            },
        )
        decision1 = self.broker.exchange(
            ExchangeRequest(
                subject_token=low_clearance,
                target_server="aws-infra-mcp",
                tool_name="deploy_service",
            )
        )
        self.assertFalse(decision1.allowed)
        self.assertIn("Clearance level 2 below required", decision1.reason)

        wrong_tenant = self.broker.mint_vendor_token(
            "okta",
            {
                "sub": "user:ext@partner.io",
                "org_id": "untrusted-sandbox",
                "scp": ["infra.deploy"],
                "groups": ["PlatformAdmin"],
                "act": {"sub": "agent:cli", "client_id": "cli"},
            },
        )
        decision2 = self.broker.exchange(
            ExchangeRequest(
                subject_token=wrong_tenant,
                target_server="aws-infra-mcp",
                tool_name="deploy_service",
            )
        )
        self.assertFalse(decision2.allowed)
        self.assertIn("not allowed", decision2.reason)

    def test_denies_missing_scopes_and_tampered_tokens(self) -> None:
        token = self.broker.mint_vendor_token(
            "keycloak",
            {
                "sub": "user:carol",
                "tenant": "acme-prod",
                "scope": "git:read",
                "realm_access": {"roles": ["mcp-reader"]},
                "azp": "kc-bot",
            },
        )
        missing_decision = self.broker.exchange(
            ExchangeRequest(
                subject_token=token,
                target_server="github-mcp",
                tool_name="open_pull_request",
            )
        )
        self.assertFalse(missing_decision.allowed)
        self.assertIn("mcp:git:pr", missing_decision.missing_scopes)

        tampered = token[:-4] + "AAAA"
        tampered_decision = self.broker.exchange(
            ExchangeRequest(
                subject_token=tampered,
                target_server="github-mcp",
                tool_name="read_file",
            )
        )
        self.assertFalse(tampered_decision.allowed)
        self.assertIn("Token validation failed", tampered_decision.reason)

    def test_interop_report_flags_auth0_missing_act(self) -> None:
        report = self.broker.interop_report()
        self.assertEqual(report.vendor_count, 4)
        self.assertEqual(report.server_count, 4)
        self.assertEqual(report.pair_count, 16)
        codes = {(issue.vendor_id, issue.code) for issue in report.issues}
        self.assertIn(("auth0", "MISSING_RFC8693_ACT"), codes)


if __name__ == "__main__":
    unittest.main()
