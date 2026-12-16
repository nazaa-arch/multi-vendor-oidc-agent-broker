"""Zero-dependency HTTP JSON API server for the Identity Broker."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .broker import IdentityBroker, create_default_broker
from .models import ExchangeRequest
from .tokens import TokenError


def make_handler(broker: IdentityBroker) -> type[BaseHTTPRequestHandler]:
    """Bind an ``IdentityBroker`` instance to an HTTP request handler class."""

    class BrokerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep server output clean unless explicitly logged

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length <= 0 or length > 1_048_576:
                raise ValueError("Request body must be between 1 byte and 1 MiB")
            data = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(data)
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_json(HTTPStatus.NO_CONTENT, {})

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "vendors": [v.vendor_id for v in broker.adapters.list_profiles()],
                        "servers": [s.server_id for s in broker.policy.list_servers()],
                    },
                )
                return
            if path == "/v1/vendors":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "vendors": [
                            {
                                "vendor_id": v.vendor_id,
                                "display_name": v.display_name,
                                "issuer": v.issuer,
                                "supports_rfc8693_act": v.supports_rfc8693_act,
                            }
                            for v in broker.adapters.list_profiles()
                        ]
                    },
                )
                return
            if path == "/v1/servers":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "servers": [
                            {
                                "server_id": s.server_id,
                                "display_name": s.display_name,
                                "audience": s.audience,
                                "auth_dialect": s.auth_dialect,
                                "tools": sorted(s.tools.keys()),
                            }
                            for s in broker.policy.list_servers()
                        ]
                    },
                )
                return
            if path == "/v1/interop-report":
                self._send_json(HTTPStatus.OK, broker.interop_report().to_dict())
                return
            if path == "/v1/audit":
                self._send_json(
                    HTTPStatus.OK,
                    {"events": [ev.to_dict() for ev in broker.audit.events()]},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/v1/normalize":
                token = body.get("subject_token")
                if isinstance(token, str) and token:
                    try:
                        principal = broker.verify_and_normalize(token)
                        self._send_json(HTTPStatus.OK, principal.to_dict())
                    except TokenError as exc:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
                    return

                claims = body.get("claims")
                if isinstance(claims, dict):
                    try:
                        principal = broker.normalize_unverified_claims(
                            claims, vendor_id=body.get("vendor_id")
                        )
                        self._send_json(HTTPStatus.OK, principal.to_dict())
                    except (TokenError, KeyError) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Provide either 'subject_token' or 'claims'"},
                )
                return

            if path == "/v1/exchange":
                subject_token = body.get("subject_token")
                target_server = body.get("target_server")
                tool_name = body.get("tool_name")
                if (
                    not isinstance(subject_token, str)
                    or not isinstance(target_server, str)
                    or not isinstance(tool_name, str)
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "error": (
                                "'subject_token', 'target_server', and "
                                "'tool_name' are required strings"
                            )
                        },
                    )
                    return

                raw_req_scopes = body.get("requested_scopes") or []
                req_scopes = (
                    frozenset(str(s) for s in raw_req_scopes)
                    if isinstance(raw_req_scopes, list)
                    else frozenset()
                )
                decision = broker.exchange(
                    ExchangeRequest(
                        subject_token=subject_token,
                        target_server=target_server,
                        tool_name=tool_name,
                        requested_scopes=req_scopes,
                        correlation_id=body.get("correlation_id"),
                    )
                )
                status = HTTPStatus.OK if decision.allowed else HTTPStatus.FORBIDDEN
                self._send_json(status, decision.to_dict())
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})

    return BrokerHandler


def run_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    broker: IdentityBroker | None = None,
) -> ThreadingHTTPServer:
    """Create and return a configured ``ThreadingHTTPServer``."""
    active_broker = broker or create_default_broker()
    return ThreadingHTTPServer((host, port), make_handler(active_broker))
