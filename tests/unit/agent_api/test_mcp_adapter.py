"""MCP adapter tests: registry parity, call results, stdio round trips and HTTP auth.

In-memory calls use the SDK's ``Client(server)``, which negotiates the modern 2026-07-28 era; the
handshake era (``initialize``) is covered explicitly in ``TestProtocolEras`` and the stdio tests.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")

import anyio  # noqa: E402
from mcp import Client, ClientSession  # noqa: E402
from mcp.client.stdio import StdioServerParameters, stdio_client  # noqa: E402
from mcp.shared.exceptions import MCPError  # noqa: E402

from friTap.agent_api.adapters import mcp_server  # noqa: E402
from friTap.agent_api.context import ToolContext  # noqa: E402
from friTap.commands.mcp import run_mcp_cli  # noqa: E402
from tests.unit.agent_api.fake_registry import (  # noqa: E402
    make_registry,
    make_reveal_registry,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
TOKEN = "s3cret"
FAKE_STDIO_SCRIPT = (
    "from friTap.agent_api.adapters.mcp_server import serve_stdio\n"
    "from friTap.agent_api.context import ToolContext\n"
    "from tests.unit.agent_api.fake_registry import make_registry\n"
    "print('stray print must not reach the protocol stream')\n"
    "serve_stdio(make_registry(), ToolContext(allow_capture=False))\n"
)


def _connected(server, fn, mode="auto"):
    """Run ``fn(client)`` against ``server`` in-process (``mode`` as for ``mcp.Client``)."""
    async def main():
        async with Client(server, mode=mode) as client:
            return await fn(client)

    return anyio.run(main)


def _in_memory(fn, mode="auto"):
    """Run ``fn(client)`` against the fake registry over an in-memory MCP connection."""
    return _connected(mcp_server.build_server(make_registry(), ToolContext(allow_capture=False)), fn, mode)


def _stdio_params(args):
    return StdioServerParameters(command=sys.executable, args=args, cwd=str(REPO_ROOT),
                                 env={**os.environ, "PYTHONPATH": str(REPO_ROOT)})


def _over_stdio(args, fn):
    """Run ``fn(client)`` against a stdio server subprocess; the client probes ``server/discover``."""
    async def main():
        with anyio.fail_after(60):
            async with Client(_stdio_params(args)) as client:
                assert client.protocol_version == MODERN_VERSION
                return await fn(client)

    return anyio.run(main)


def _over_stdio_legacy(args, fn):
    """Run ``fn(session)`` over stdio after a handshake-era ``initialize`` (a pre-2026 client)."""
    async def main():
        with anyio.fail_after(60):
            async with stdio_client(_stdio_params(args)) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    return init, await fn(session)

    return anyio.run(main)


def _payload(result):
    return json.loads(result.content[0].text)


class TestDefinitions:
    def test_list_tools_matches_registry(self):
        reg = make_registry()
        tools = _in_memory(lambda s: s.list_tools())
        assert [t.name for t in tools.tools] == reg.names()
        for tool, spec in zip(tools.tools, reg.specs()):
            assert tool.input_schema == spec.params_schema
            assert tool.description == spec.summary

    def test_annotations_follow_kind(self):
        """Tools without declared hints get the conservative defaults."""
        reg = make_registry()
        echo = mcp_server.tool_definition(reg.get("echo"))
        capture = mcp_server.tool_definition(reg.get("start_thing"))
        assert echo.annotations.read_only_hint is True and echo.annotations.destructive_hint is False
        assert echo.annotations.idempotent_hint is True and echo.annotations.open_world_hint is False
        assert capture.annotations.read_only_hint is False and capture.annotations.destructive_hint is True
        assert capture.annotations.idempotent_hint is False and capture.annotations.open_world_hint is True
        assert echo.title == echo.annotations.title == "Echo"

    def test_real_tools_declare_explicit_hints_and_titles(self):
        from friTap.agent_api.registry import registry

        for spec in registry.specs():
            assert spec.hints is not None, spec.name
            tool = mcp_server.tool_definition(spec)
            assert tool.title and tool.annotations.title == tool.title, spec.name
            assert tool.annotations.read_only_hint is (not spec.mutating), spec.name

    @pytest.mark.parametrize("name,read_only,destructive,idempotent,open_world", [
        ("get_digest", True, False, True, False),
        ("list_supported_protocols", True, False, True, False),
        ("diff", True, False, True, False),
        ("export", False, True, True, False),
        ("mark_phase", False, False, False, False),
        ("list_sessions", True, False, True, False),
        ("list_devices", True, False, True, True),
        ("list_apps", True, False, True, True),
        ("discover_processes", False, True, False, True),
        ("capture_status", True, False, True, True),
        ("start_capture", False, True, False, True),
        ("stop_capture", False, True, True, True),
    ])
    def test_real_tool_hints(self, name, read_only, destructive, idempotent, open_world):
        from friTap.agent_api.registry import registry

        hints = mcp_server.tool_definition(registry.get(name)).annotations
        assert (hints.read_only_hint, hints.destructive_hint, hints.idempotent_hint,
                hints.open_world_hint) == (read_only, destructive, idempotent, open_world)

    def test_mutating_tool_cannot_be_hinted_read_only(self):
        from friTap.agent_api.registry import ToolSpec, read_hints

        with pytest.raises(ValueError, match="read-only"):
            ToolSpec("w", "Writes.", {"type": "object"}, lambda p, c: {}, "export", mutating=True,
                     hints=read_hints("Writes"))

    def test_output_schema_is_result_schema(self):
        reg = make_registry()
        tools = {t.name: t for t in _in_memory(lambda s: s.list_tools()).tools}
        assert tools["echo"].output_schema == reg.get("echo").result_schema
        assert tools["fail"].output_schema is None  # declares no result_schema

    def test_real_tools_have_no_top_level_combinators(self):
        """Claude rejects a top-level oneOf/anyOf/allOf and silently drops the tool."""
        from friTap.agent_api.registry import registry
        from friTap.agent_api.schema import TOP_LEVEL_COMBINATORS

        for spec in registry.specs():
            tool = mcp_server.tool_definition(spec)
            assert not set(TOP_LEVEL_COMBINATORS) & set(tool.input_schema), spec.name

    def test_source_group_moves_into_description(self):
        from friTap.agent_api.registry import registry

        spec = registry.get("get_digest")
        tool = mcp_server.tool_definition(spec)
        assert "oneOf" in spec.params_schema  # the registry keeps validating it
        assert tool.description.startswith(spec.summary)
        assert tool.description.endswith("Give exactly one of: tap, session_id.")


class TestCapturePolicyListing:
    @staticmethod
    def _listed(allow_capture):
        from friTap.agent_api.registry import registry

        server = mcp_server.build_server(registry, ToolContext(allow_capture=allow_capture))

        async def names(client):
            return [t.name for t in (await client.list_tools()).tools]

        return _connected(server, names)

    def test_capture_tools_hidden_without_allow_capture(self):
        listed = self._listed(False)
        for name in ("start_capture", "capture_status", "stop_capture", "mark_phase",
                     "list_sessions", "discover_processes"):
            assert name not in listed
        assert {"get_digest", "list_devices", "list_apps", "export"} <= set(listed)

    def test_capture_tools_listed_with_allow_capture(self):
        from friTap.agent_api.registry import registry

        assert self._listed(True) == registry.names()

    def test_hidden_capture_tool_is_still_refused(self, tmp_path):
        from friTap.agent_api.registry import registry

        server = mcp_server.build_server(registry, ToolContext(root=tmp_path, allow_capture=False))
        result = _connected(server, lambda c: c.call_tool("start_capture", {"target": "com.example.app"}))
        assert result.is_error and _payload(result)["error_type"] == "forbidden"


class TestInstructions:
    @pytest.mark.parametrize("mode", ["auto", "legacy"])
    def test_connection_returns_instructions(self, mode):
        """``server/discover`` (modern) and ``initialize`` (legacy) both carry the instructions."""
        instructions = _in_memory(lambda c: _value(c.instructions), mode)
        assert instructions == mcp_server.SERVER_INSTRUCTIONS
        assert "get_digest" in instructions and "--allow-capture" in instructions


async def _value(value):
    return value


class TestCallTool:
    def test_success_has_text_and_structured_content(self):
        result = _in_memory(lambda s: s.call_tool("echo", {"text": "hi", "times": 2}))
        assert not result.is_error
        assert _payload(result)["echo"] == "hihi"
        assert result.structured_content["echo"] == "hihi"

    def test_context_reaches_handler(self):
        result = _in_memory(lambda s: s.call_tool("start_thing", {}))
        assert _payload(result)["allow_capture"] is False

    def test_bad_param_is_error_json(self):
        result = _in_memory(lambda s: s.call_tool("echo", {"times": 0}))
        assert result.is_error
        assert _payload(result)["error_type"] == "bad_param"

    def test_unknown_tool_and_runtime_error(self):
        unknown = _in_memory(lambda s: s.call_tool("ech", {}))
        assert unknown.is_error and _payload(unknown)["error_type"] == "unknown_tool"
        failed = _in_memory(lambda s: s.call_tool("fail", {}))
        assert failed.is_error and _payload(failed)["exit_code"] == 1


@pytest.fixture
def fake_skills(tmp_path, monkeypatch):
    """Two fake skills patched in place of the packaged ones."""
    import friTap.skills as skills_pkg

    for name, description in (("zeta-skill", "Zeta does z."), ("alpha-skill", "Alpha does a.")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "SKILL.md").write_text(
            f"---\nname: {name}\ndescription: {description}\n---\n# {name} body\n", encoding="utf-8")
    monkeypatch.setattr(skills_pkg, "skills_root", lambda: tmp_path)
    return tmp_path


class TestPrompts:
    def test_capability_is_advertised(self):
        from mcp.server.lowlevel import NotificationOptions

        server = mcp_server.build_server(make_registry(), ToolContext(allow_capture=False))
        assert server.get_capabilities(NotificationOptions(), {}).prompts is not None
        init = server.create_initialization_options()
        assert init.capabilities.prompts is not None and init.capabilities.tools is not None

    def test_list_prompts_mirrors_skills(self, fake_skills):
        prompts = _in_memory(lambda s: s.list_prompts()).prompts
        assert [p.name for p in prompts] == ["alpha-skill", "zeta-skill"]
        assert prompts[0].description == "Alpha does a."
        assert [(a.name, a.required) for a in prompts[0].arguments] == [("target", False), ("device", False)]

    def test_list_prompts_covers_packaged_skills(self):
        from friTap.skills import list_skills

        prompts = _in_memory(lambda s: s.list_prompts()).prompts
        assert [p.name for p in prompts] == [skill.name for skill in list_skills()]

    def test_get_prompt_without_arguments_is_skill_body(self, fake_skills):
        result = _in_memory(lambda s: s.get_prompt("alpha-skill"))
        assert len(result.messages) == 1
        message = result.messages[0]
        assert message.role == "user" and message.content.type == "text"
        assert message.content.text == "# alpha-skill body"
        assert result.description == "Alpha does a."

    def test_get_prompt_fills_target_and_device(self, fake_skills):
        result = _in_memory(lambda s: s.get_prompt("zeta-skill", {"target": "com.example", "device": "emu-1"}))
        text = result.messages[0].content.text
        first_line, _, body = text.partition("\n\n")
        assert "com.example" in first_line and "emu-1" in first_line
        assert body == "# zeta-skill body"

    def test_get_prompt_target_only(self, fake_skills):
        text = _in_memory(lambda s: s.get_prompt("zeta-skill", {"target": "1234"})).messages[0].content.text
        assert text.startswith("Apply this workflow to target `1234`.")
        assert "device" not in text.split("\n")[0]

    def test_unknown_prompt_is_invalid_params(self, fake_skills):
        from mcp import types

        async def request_unknown(session):
            try:
                await session.get_prompt("nope")
            except MCPError as err:
                return err.error
            return None

        error = _in_memory(request_unknown)
        assert error is not None and error.code == types.INVALID_PARAMS
        assert "nope" in error.message

    def test_unknown_prompt_error_data(self, fake_skills):
        with pytest.raises(MCPError) as caught:
            mcp_server.get_prompt_result("nope", None)
        assert caught.value.error.data["error_type"] == "unknown_prompt"

    def test_preamble_empty_without_values(self):
        assert mcp_server.prompt_preamble(None) == ""
        assert mcp_server.prompt_preamble({"target": "", "device": None}) == ""


class TestValueGating:
    def test_mcp_denies_values_by_default(self, monkeypatch):
        seen = {}
        monkeypatch.setattr(mcp_server, "serve_stdio", lambda reg, ctx: seen.update(ctx=ctx))
        assert run_mcp_cli([]) == 0
        assert seen["ctx"].allow_values is False
        assert run_mcp_cli(["--allow-values"]) == 0
        assert seen["ctx"].allow_values is True

    def test_show_values_is_forbidden_error(self):
        server = mcp_server.build_server(make_reveal_registry(), ToolContext(allow_values=False))
        result = _connected(server, lambda c: c.call_tool("reveal", {"show_values": True}))
        assert result.is_error
        assert _payload(result)["error_type"] == "forbidden"


class TestStdio:
    def test_fake_registry_round_trip(self):
        async def run(session):
            return await session.list_tools(), await session.call_tool("echo", {"text": "x"})

        tools, result = _over_stdio(["-c", FAKE_STDIO_SCRIPT], run)
        assert [t.name for t in tools.tools] == ["echo", "fail", "start_thing"]
        assert _payload(result)["echo"] == "x"

    def test_fritap_mcp_dispatch_round_trip(self):
        async def run(session):
            return await session.list_tools(), await session.call_tool("no_such_tool", {})

        tools, result = _over_stdio(["-m", "friTap.friTap", "mcp"], run)
        from friTap.agent_api import registry

        visible = [spec.name for spec in registry.specs() if not spec.requires_capture]
        assert sorted(t.name for t in tools.tools) == visible  # no --allow-capture
        assert result.is_error and _payload(result)["error_type"] == "unknown_tool"

    def test_fritap_mcp_allow_capture_lists_everything(self):
        async def run(session):
            return await session.list_tools()

        tools = _over_stdio(["-m", "friTap.friTap", "mcp", "--allow-capture"], run)
        from friTap.agent_api import registry

        assert sorted(t.name for t in tools.tools) == registry.names()

    def test_fritap_mcp_prompts_round_trip(self):
        from friTap.skills import get_skill, list_skills

        prompt_args = {"target": "com.android.chrome", "device": "emulator-5556"}

        async def run(session):
            prompts = await session.list_prompts()
            rendered = await session.get_prompt("fritap-capture", prompt_args)
            try:
                await session.get_prompt("no-such-skill")
                unknown_error = None
            except MCPError as err:
                unknown_error = err.error
            return prompts, rendered, unknown_error

        prompts, rendered, unknown_error = _over_stdio(["-m", "friTap.friTap", "mcp"], run)

        assert sorted(p.name for p in prompts.prompts) == sorted(s.name for s in list_skills())
        capture = next(p for p in prompts.prompts if p.name == "fritap-capture")
        assert [a.name for a in capture.arguments] == [name for name, _ in mcp_server.PROMPT_ARGUMENTS]
        text = rendered.messages[0].content.text
        assert get_skill("fritap-capture").body in text
        assert "com.android.chrome" in text and "emulator-5556" in text
        assert unknown_error is not None and "no-such-skill" in unknown_error.message


class TestProtocolEras:
    """One server, both protocol eras: 2026-07-28 (``server/discover``) and ``initialize`` (<= 2025-11-25)."""

    def test_modern_client_discovers_in_memory(self):
        async def run(client):
            discovered = client.session.discover_result
            return (client.protocol_version, discovered, await client.list_tools(),
                    await client.call_tool("echo", {"text": "m"}))

        version, discovered, tools, result = _in_memory(run)
        assert version == MODERN_VERSION
        assert discovered is not None and MODERN_VERSION in discovered.supported_versions
        assert discovered.instructions == mcp_server.SERVER_INSTRUCTIONS
        assert discovered.capabilities.tools is not None and discovered.capabilities.prompts is not None
        assert [t.name for t in tools.tools] == ["echo", "fail", "start_thing"]
        assert result.structured_content["echo"] == "m"

    def test_legacy_client_in_memory(self):
        async def run(client):
            return (client.protocol_version, client.session.initialize_result,
                    await client.call_tool("echo", {"text": "l"}), await client.call_tool("fail", {}))

        version, init, result, failed = _in_memory(run, mode="legacy")
        assert version == LEGACY_VERSION and init.server_info.name == "fritap"
        assert result.structured_content["echo"] == "l"
        assert failed.is_error and _payload(failed)["exit_code"] == 1

    def test_legacy_initialize_over_stdio(self):
        async def run(session):
            return await session.list_tools(), await session.call_tool("echo", {"text": "x"})

        init, (tools, result) = _over_stdio_legacy(["-c", FAKE_STDIO_SCRIPT], run)
        assert init.protocol_version == LEGACY_VERSION
        assert init.instructions == mcp_server.SERVER_INSTRUCTIONS
        assert [t.name for t in tools.tools] == ["echo", "fail", "start_thing"]
        assert _payload(result)["echo"] == "x"


class TestHttpEras:
    """Real streamable HTTP (uvicorn on a free loopback port) with token auth, both eras."""

    @pytest.fixture(scope="class")
    def http_url(self):
        url, stop = _serve_http_in_thread(make_registry(), ToolContext())
        yield url
        stop()

    @staticmethod
    def _call(url, mode, token=TOKEN):
        import httpx2
        from mcp.client.streamable_http import streamable_http_client

        async def main():
            headers = {"Authorization": f"Bearer {token}"}
            with anyio.fail_after(30):
                async with httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=60)) as http:
                    async with Client(streamable_http_client(url, http_client=http), mode=mode) as client:
                        return (client.protocol_version, client.session.discover_result,
                                client.instructions, await client.list_tools(),
                                await client.call_tool("echo", {"text": "h", "times": 3}),
                                await client.call_tool("fail", {}))

        return anyio.run(main)

    @pytest.mark.parametrize("mode,version", [("auto", MODERN_VERSION), ("legacy", LEGACY_VERSION)])
    def test_round_trip(self, http_url, mode, version):
        negotiated, discovered, instructions, tools, result, failed = self._call(http_url, mode)
        assert negotiated == version
        assert (discovered is not None) is (mode == "auto")  # modern: a real server/discover over HTTP
        assert instructions == mcp_server.SERVER_INSTRUCTIONS
        assert [t.name for t in tools.tools] == ["echo", "fail", "start_thing"]
        assert result.structured_content["echo"] == "hhh" and not result.is_error
        assert failed.is_error and _payload(failed)["error_type"] == "runtime_error"

    def test_modern_request_without_token_is_401(self, http_url):
        import httpx2

        body = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}
        resp = httpx2.post(http_url, json=body, headers={"MCP-Protocol-Version": MODERN_VERSION})
        assert resp.status_code == 401 and resp.json()["error_type"] == "unauthorized"


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _serve_http_in_thread(registry, context):
    """Start ``build_http_app`` under uvicorn in a daemon thread; returns ``(url, stop)``."""
    import threading
    import time

    import uvicorn

    port = _free_port()
    app = mcp_server.build_http_app(registry, context, host="127.0.0.1", port=port, token=TOKEN)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.02)

    def stop():
        server.should_exit = True
        thread.join(10)

    return f"http://127.0.0.1:{port}{mcp_server.MCP_PATH}", stop


class TestHttp:
    def _client(self, token):
        from starlette.testclient import TestClient

        app = mcp_server.build_http_app(make_registry(), ToolContext(), host="127.0.0.1", token=token)
        return TestClient(app, base_url="http://127.0.0.1:8765")

    def test_token_required(self):
        with self._client("s3cret") as client:
            resp = client.post("/mcp/", json={})
            assert resp.status_code == 401 and resp.json()["error_type"] == "unauthorized"

    @pytest.mark.parametrize("protocol_version", ["2025-06-18", LEGACY_VERSION])
    def test_token_accepted_reaches_mcp(self, protocol_version):
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": protocol_version, "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"}}}
        headers = {"Authorization": "Bearer s3cret", "Accept": "application/json, text/event-stream"}
        with self._client("s3cret") as client:
            resp = client.post("/mcp/", json=init, headers=headers)
            assert resp.status_code == 200
            assert resp.headers.get("mcp-session-id")  # the legacy leg keeps its session


class TestCli:
    def test_http_non_loopback_without_token_refused(self, monkeypatch, capsys):
        monkeypatch.delenv("FRITAP_API_TOKEN", raising=False)
        with pytest.raises(SystemExit) as info:
            run_mcp_cli(["--http", "--host", "0.0.0.0"])
        assert info.value.code == 2
        assert "without --token" in capsys.readouterr().err

    def test_missing_mcp_package(self, monkeypatch, capsys):
        monkeypatch.setattr(mcp_server, "mcp_available", lambda: False)
        assert run_mcp_cli([]) == 2
        err = json.loads(capsys.readouterr().err)
        assert err["error"] == "mcp package not installed" and err["exit_code"] == 2
