"""Host/Origin checks of the streamable-HTTP MCP server (``--allowed-origin`` / ``--allowed-host``)."""

from __future__ import annotations

import logging

import pytest

from friTap.agent_api.adapters import bind_policy
from friTap.agent_api.adapters.bind_policy import LOOPBACK_HOSTS, header_policy
from friTap.agent_api.context import ToolContext
from tests.unit.agent_api.fake_registry import make_registry

TOKEN = "s3cret"
GOOD_ORIGIN = "https://app.example"
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
#: A 2026-07-28 request: no handshake, the version and capabilities ride in ``_meta`` (and headers).
MODERN_VERSION = "2026-07-28"
DISCOVER = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": {
    "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
    "io.modelcontextprotocol/clientCapabilities": {}}}}
MODERN_HEADERS = {"MCP-Protocol-Version": MODERN_VERSION, "Mcp-Method": "server/discover"}


class TestHeaderPolicy:
    def test_loopback_default_is_unchanged(self):
        policy = header_policy("127.0.0.1", 8765)
        assert policy.allowed_hosts == LOOPBACK_HOSTS
        assert policy.allowed_origins == tuple(f"http://{host}" for host in LOOPBACK_HOSTS)

    def test_loopback_adds_extra_origins(self):
        assert GOOD_ORIGIN in header_policy("localhost", 8765, allowed_origins=[GOOD_ORIGIN]).allowed_origins

    def test_non_loopback_without_origins_has_no_checks(self):
        assert header_policy("10.0.0.5", 8765) is None

    def test_non_loopback_with_origins_derives_hosts_from_bind(self):
        policy = header_policy("10.0.0.5", 8765, allowed_origins=[GOOD_ORIGIN], allowed_hosts=["mcp.lan"])
        assert policy.allowed_hosts == ("10.0.0.5:8765", "10.0.0.5", "mcp.lan")
        assert policy.allowed_origins == (GOOD_ORIGIN,)

    def test_ipv6_bind_is_bracketed(self):
        assert header_policy("fd00::5", 80, allowed_origins=[GOOD_ORIGIN]).allowed_hosts[0] == "[fd00::5]:80"

    def test_wildcard_bind_uses_local_names(self, monkeypatch):
        monkeypatch.setattr(bind_policy.socket, "gethostname", lambda: "box")
        monkeypatch.setattr(bind_policy.socket, "getfqdn", lambda: "box.lan")
        hosts = header_policy("0.0.0.0", 8765, allowed_origins=[GOOD_ORIGIN]).allowed_hosts
        assert {"box:8765", "box.lan:8765", "127.0.0.1:8765", "localhost:8765"} <= set(hosts)
        assert "0.0.0.0:8765" not in hosts


pytest.importorskip("mcp")


def _client(host: str, **options):
    from starlette.testclient import TestClient

    from friTap.agent_api.adapters import mcp_server

    app = mcp_server.build_http_app(make_registry(), ToolContext(), host=host, port=8765,
                                    token=TOKEN, **options)
    return TestClient(app, base_url=f"http://{host}:8765")


def _post(client, origin: str | None = None, *, modern: bool = False):
    """POST a legacy ``initialize`` or (``modern``) a 2026-07-28 ``server/discover``."""
    headers = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json, text/event-stream"}
    if modern:
        headers.update(MODERN_HEADERS)
    if origin is not None:
        headers["Origin"] = origin
    return client.post("/mcp/", json=DISCOVER if modern else INIT, headers=headers)


ERAS = pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])


class TestNonLoopbackWithAllowedOrigin:
    @ERAS
    def test_foreign_origin_is_403(self, modern):
        with _client("10.0.0.5", allowed_origins=[GOOD_ORIGIN]) as client:
            assert _post(client, "https://evil.example", modern=modern).status_code == 403

    @ERAS
    def test_allowed_origin_passes(self, modern):
        with _client("10.0.0.5", allowed_origins=[GOOD_ORIGIN]) as client:
            assert _post(client, GOOD_ORIGIN, modern=modern).status_code == 200

    @ERAS
    def test_missing_origin_passes(self, modern):
        with _client("10.0.0.5", allowed_origins=[GOOD_ORIGIN]) as client:
            assert _post(client, modern=modern).status_code == 200

    def test_modern_request_is_sessionless(self):
        with _client("10.0.0.5", allowed_origins=[GOOD_ORIGIN]) as client:
            resp = _post(client, GOOD_ORIGIN, modern=True)
        assert resp.status_code == 200 and "mcp-session-id" not in resp.headers
        assert resp.json()["result"]["instructions"]

    @ERAS
    def test_unknown_host_is_rejected(self, modern):
        from starlette.testclient import TestClient

        from friTap.agent_api.adapters import mcp_server

        app = mcp_server.build_http_app(make_registry(), ToolContext(), host="10.0.0.5", port=8765,
                                        token=TOKEN, allowed_origins=[GOOD_ORIGIN])
        with TestClient(app, base_url="http://attacker.example:8765") as client:
            assert _post(client, modern=modern).status_code == 421


class TestNonLoopbackWithoutAllowedOrigin:
    def test_any_origin_still_passes_and_warns(self):
        records = []
        handler = logging.Handler()
        handler.emit = records.append
        logger = logging.getLogger("friTap.agent_api.mcp")
        logger.addHandler(handler)
        try:
            with _client("10.0.0.5") as client:
                assert _post(client, "https://evil.example").status_code == 200
                assert _post(client).status_code == 200
        finally:
            logger.removeHandler(handler)
        messages = [record.getMessage() for record in records]
        assert any("--allowed-origin" in message for message in messages)


class TestLoopbackUnchanged:
    @ERAS
    def test_foreign_origin_is_403(self, modern):
        with _client("127.0.0.1") as client:
            assert _post(client, "https://evil.example", modern=modern).status_code == 403

    @ERAS
    def test_local_origin_passes(self, modern):
        with _client("127.0.0.1") as client:
            assert _post(client, "http://localhost:3000", modern=modern).status_code == 200


class TestCli:
    def test_allowed_origin_and_host_reach_serve_http(self, monkeypatch):
        from friTap.agent_api.adapters import mcp_server
        from friTap.commands.mcp import run_mcp_cli

        seen = {}
        monkeypatch.setattr(mcp_server, "serve_http", lambda *_args, **kwargs: seen.update(kwargs))
        argv = ["--http", "--host", "0.0.0.0", "--token", TOKEN, "--allowed-origin", GOOD_ORIGIN,
                "--allowed-origin", "https://two.example", "--allowed-host", "192.168.1.5:8765"]
        assert run_mcp_cli(argv) == 0
        assert seen["allowed_origins"] == [GOOD_ORIGIN, "https://two.example"]
        assert seen["allowed_hosts"] == ["192.168.1.5:8765"]

    def test_defaults_are_empty(self, monkeypatch):
        from friTap.agent_api.adapters import mcp_server
        from friTap.commands.mcp import run_mcp_cli

        seen = {}
        monkeypatch.setattr(mcp_server, "serve_http", lambda *_args, **kwargs: seen.update(kwargs))
        assert run_mcp_cli(["--http"]) == 0
        assert seen["allowed_origins"] == [] and seen["allowed_hosts"] == []
