import contextlib
import io
import json
import threading
import unittest
import urllib.error
import urllib.request

from oidc_agent_broker.__main__ import main as cli_main
from oidc_agent_broker.broker import create_default_broker
from oidc_agent_broker.server import run_server


class TestCliAndHttpServer(unittest.TestCase):
    def test_cli_demo_and_interop_check(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("Multi-Vendor OIDC-for-Agents Identity Broker Demo", buf.getvalue())

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            code2 = cli_main(["interop-check"])
        self.assertEqual(code2, 0)
        report = json.loads(buf2.getvalue())
        self.assertEqual(report["pair_count"], 16)

    def test_cli_mint_and_exchange(self) -> None:
        mint_out = io.StringIO()
        with contextlib.redirect_stdout(mint_out):
            rc = cli_main(
                [
                    "mint-demo-token",
                    "--vendor",
                    "okta",
                    "--sub",
                    "user:alice@acme.io",
                    "--scopes",
                    "code.read code.write",
                    "--roles",
                    "Engineering",
                ]
            )
        self.assertEqual(rc, 0)
        token = mint_out.getvalue().strip()

        exch_out = io.StringIO()
        with contextlib.redirect_stdout(exch_out):
            rc2 = cli_main(
                [
                    "exchange",
                    "--token",
                    token,
                    "--server",
                    "github-mcp",
                    "--tool",
                    "open_pull_request",
                ]
            )
        self.assertEqual(rc2, 0)
        payload = json.loads(exch_out.getvalue())
        self.assertTrue(payload["allowed"])
        self.assertEqual(
            payload["granted_downstream_scopes"],
            ["repo:contents:read", "repo:pull_requests:write"],
        )

    def test_http_server_endpoints(self) -> None:
        broker = create_default_broker()
        server = run_server(host="127.0.0.1", port=0, broker=broker)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health") as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")

            token = broker.mint_vendor_token(
                "keycloak",
                {
                    "sub": "user:carol",
                    "tenant": "acme-prod",
                    "scope": "pg:select",
                    "realm_access": {"roles": ["mcp-reader"]},
                    "azp": "pg-agent",
                },
            )
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/exchange",
                data=json.dumps(
                    {
                        "subject_token": token,
                        "target_server": "postgres-mcp",
                        "tool_name": "run_select",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                exch = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(exch["allowed"])
                self.assertEqual(exch["granted_downstream_scopes"], ["pg:read_only"])

            # Denied request returns 403
            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/exchange",
                data=json.dumps(
                    {
                        "subject_token": token,
                        "target_server": "postgres-mcp",
                        "tool_name": "execute_migration",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
