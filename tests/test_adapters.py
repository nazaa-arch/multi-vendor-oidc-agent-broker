import unittest

from oidc_agent_broker.broker import create_default_broker


class TestVendorAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self.broker = create_default_broker()

    def test_okta_array_scopes_and_groups(self) -> None:
        principal = self.broker.normalize_unverified_claims(
            {
                "iss": "https://corp.okta.com/oauth2/default",
                "sub": "user:alice@acme.io",
                "org_id": "acme-prod",
                "scp": ["code.read", "db.readonly"],
                "groups": ["Engineering"],
                "act": {"sub": "agent:planner", "client_id": "planner-cli"},
            }
        )
        self.assertEqual(principal.vendor, "okta")
        self.assertEqual(principal.tenant_id, "acme-prod")
        self.assertEqual(principal.delegation_depth, 1)
        self.assertEqual(principal.clearance_level, 2)
        self.assertIn("mcp:git:read", principal.canonical_scopes)
        self.assertIn("mcp:fs:read", principal.canonical_scopes)
        self.assertIn("mcp:db:query", principal.canonical_scopes)

    def test_entra_space_delimited_scopes_and_nested_act(self) -> None:
        principal = self.broker.normalize_unverified_claims(
            {
                "iss": "https://login.microsoftonline.com/contoso-tenant/v2.0",
                "sub": "user:bob@contoso.com",
                "tid": "contoso-prod",
                "scp": "Files.ReadWrite SQL.Read",
                "roles": ["Agent.Operator", "Cloud.ReleaseManager"],
                "act": {
                    "sub": "agent:orch",
                    "azp": "orch",
                    "act": {"sub": "agent:sub", "azp": "sub-worker"},
                },
            }
        )
        self.assertEqual(principal.vendor, "entra")
        self.assertEqual(principal.delegation_depth, 2)
        self.assertEqual(principal.clearance_level, 4)
        self.assertEqual(principal.agent_id, "sub-worker")
        self.assertIn("mcp:fs:write", principal.canonical_scopes)
        self.assertIn("mcp:cloud:deploy", principal.canonical_scopes)

    def test_keycloak_nested_realm_roles_and_denied_override(self) -> None:
        principal = self.broker.normalize_unverified_claims(
            {
                "iss": "https://sso.internal.example/realms/agents",
                "sub": "user:carol",
                "tenant": "acme-prod",
                "scope": "pg:select pg:dml",
                "realm_access": {"roles": ["mcp-reader"]},
                "denied_scopes": "mcp:db:mutate",
                "azp": "kc-agent",
            }
        )
        self.assertEqual(principal.vendor, "keycloak")
        self.assertIn("mcp:db:query", principal.canonical_scopes)
        self.assertNotIn("mcp:db:mutate", principal.canonical_scopes)
        self.assertIn("mcp:db:mutate", principal.denied_scopes)

    def test_auth0_synthesizes_actor_chain_from_delegated_by(self) -> None:
        principal = self.broker.normalize_unverified_claims(
            {
                "iss": "https://acme-ai.us.auth0.com/",
                "sub": "auth0|42",
                "org_id": "acme-prod",
                "permissions": ["read:files", "write:files"],
                "https://acme-ai.example/roles": ["developer"],
                "agent_id": "patch-bot",
                "delegated_by": "auth0|42",
            }
        )
        self.assertEqual(principal.vendor, "auth0")
        self.assertEqual(principal.delegation_depth, 1)
        self.assertEqual(len(principal.actor_chain), 1)
        self.assertEqual(principal.actor_chain[0].client_id, "patch-bot")


if __name__ == "__main__":
    unittest.main()
