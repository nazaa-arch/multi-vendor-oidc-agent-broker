import time
import unittest

from oidc_agent_broker.models import ActorNode
from oidc_agent_broker.tokens import (
    TokenError,
    build_nested_act_claim,
    decode_unverified_jwt,
    extract_actor_chain,
    sign_hs256_jwt,
    verify_hs256_jwt,
)


class TestTokens(unittest.TestCase):
    def test_sign_and_verify_hs256_roundtrip(self) -> None:
        now = 1_800_000_000.0
        claims = {
            "iss": "https://corp.okta.com/oauth2/default",
            "sub": "user:alice@acme.io",
            "aud": "api://agent-broker",
            "iat": int(now),
            "exp": int(now) + 300,
        }
        token = sign_hs256_jwt(claims, "top-secret")
        header, payload = decode_unverified_jwt(token)
        self.assertEqual(header["alg"], "HS256")
        self.assertEqual(payload["sub"], "user:alice@acme.io")

        verified = verify_hs256_jwt(
            token,
            "top-secret",
            expected_issuer="https://corp.okta.com/oauth2/default",
            expected_audience="api://agent-broker",
            now=now + 60,
        )
        self.assertEqual(verified["sub"], "user:alice@acme.io")

    def test_verify_rejects_bad_signature_expired_and_audience_mismatch(self) -> None:
        now = 1_800_000_000.0
        token = sign_hs256_jwt(
            {
                "iss": "https://issuer.example",
                "sub": "user:bob",
                "aud": ["aud-a", "aud-b"],
                "exp": int(now) + 60,
                "nbf": int(now) + 10,
            },
            "secret-1",
        )
        with self.assertRaises(TokenError):
            verify_hs256_jwt(token, "wrong-secret", now=now + 20)
        with self.assertRaises(TokenError):
            verify_hs256_jwt(token, "secret-1", now=now + 200)
        with self.assertRaises(TokenError):
            verify_hs256_jwt(token, "secret-1", now=now - 100)
        with self.assertRaises(TokenError):
            verify_hs256_jwt(
                token, "secret-1", expected_issuer="https://other", now=now + 20
            )
        with self.assertRaises(TokenError):
            verify_hs256_jwt(
                token, "secret-1", expected_audience="aud-c", now=now + 20
            )

    def test_nested_act_chain_roundtrip_and_depth_guard(self) -> None:
        chain = (
            ActorNode(sub="agent:orchestrator", client_id="orch-1", vendor="okta"),
            ActorNode(sub="agent:worker", client_id="work-2", vendor="entra"),
        )
        act_claim = build_nested_act_claim(chain)
        self.assertIsNotNone(act_claim)
        parsed = extract_actor_chain({"act": act_claim})
        self.assertEqual(parsed, chain)

        with self.assertRaises(TokenError):
            extract_actor_chain({"act": {"client_id": "missing-sub"}})

        with self.assertRaises(TokenError):
            extract_actor_chain(
                {"act": {"sub": "a", "act": {"sub": "b"}}},
                max_chain_scan=1,
            )

    def test_malformed_jwt_raises(self) -> None:
        with self.assertRaises(TokenError):
            decode_unverified_jwt("not-a-jwt")
        with self.assertRaises(TokenError):
            verify_hs256_jwt("a.b.c", "secret", now=time.time())


if __name__ == "__main__":
    unittest.main()
