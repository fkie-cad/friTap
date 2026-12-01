"""MCP ``outputSchema``: every published schema is a valid object schema and real results conform.

MCP clients validate ``structuredContent`` against a tool's ``outputSchema`` (the Python SDK raises on
a mismatch), so a schema that is wrong for a real result breaks the tool for every client. Each
registered tool is run once (read tools on a synthetic ``.tap``, capture tools against the fake friTap
child of ``test_capture``, device tools with the device layer faked) and its result validated.
"""

from __future__ import annotations

import json
import sys
import time

import pytest

pytest.importorskip("mcp")
jsonschema = pytest.importorskip("jsonschema")

from friTap import android_discovery  # noqa: E402
from friTap.agent_api import tools_capture, tools_read  # noqa: E402
from friTap.agent_api.adapters import mcp_server  # noqa: E402
from friTap.agent_api.capture import manager as manager_module  # noqa: E402
from friTap.agent_api.capture.manager import SessionManager  # noqa: E402
from friTap.agent_api.context import ToolContext  # noqa: E402
from friTap.agent_api.registry import Registry  # noqa: E402
from friTap.agent_api.registry import registry as process_registry  # noqa: E402
from friTap.agent_api.services import capture as capture_service  # noqa: E402
from friTap.commands import devices as device_listing  # noqa: E402
from tests.unit._digest_helpers import EMAIL  # noqa: E402
from tests.unit._digest_helpers import http_flow as _http_flow  # noqa: E402
from tests.unit._digest_helpers import json_body as _json_body  # noqa: E402
from tests.unit._digest_helpers import signal_flow as _signal_flow  # noqa: E402
from tests.unit._digest_helpers import write_tap as _write_tap  # noqa: E402
from tests.unit.agent_api.test_capture import FAKE_CHILD  # noqa: E402
from tests.unit.agent_api.test_process_discovery import PROFILE, TARGET  # noqa: E402

#: A response cap small enough to force ``capped_json`` to trim lists (``truncated`` documents).
TINY_RESPONSE_BYTES = 600


def _flows(prefix: str, count: int):
    flows = [_http_flow(f"{prefix}-{i}", url=f"/v1/users/{1000 + i}/profile?lang=en",
                        body=_json_body(uid=i), headers={"authorization": "Bearer tok.en.x"},
                        started=1_700_000_000.0 + i)
             for i in range(count)]
    flows.append(_http_flow(f"{prefix}-rare", host="rare.example.net", method="GET",
                            url="/static/app.js", content_type="", status=404,
                            started=1_700_000_060.0))
    flows.append(_signal_flow(f"{prefix}-sig"))
    return flows


@pytest.fixture
def root(tmp_path):
    path = tmp_path / "root"
    path.mkdir()
    _write_tap(path / "a.tap", _flows("a", 3))
    _write_tap(path / "b.tap", _flows("b", 5))
    return path


@pytest.fixture
def fake_devices(monkeypatch):
    class Device:
        id, name, type = "emulator-5556", "Emu", "usb"

    apps = [{"name": "App", "identifier": "com.example.app", "pid": 42, "kind": "app"},
            {"name": "Other", "identifier": None, "pid": 7, "kind": "process"}]
    monkeypatch.setattr(device_listing, "list_devices",
                        lambda: [{"id": "local", "name": "Local", "type": "local"}])
    monkeypatch.setattr(device_listing, "resolve_device", lambda args: Device())
    monkeypatch.setattr(device_listing, "list_apps", lambda dev, running_only=False: apps)
    monkeypatch.setattr(android_discovery, "discover_profile_document",
                        lambda serial, package, duration, **options: json.loads(json.dumps(PROFILE)))


@pytest.fixture
def fake_manager(tmp_path, monkeypatch):
    script = tmp_path / "fake_fritap.py"
    script.write_text(FAKE_CHILD)
    manager = SessionManager(max_sessions=2, command=[sys.executable, str(script)])
    monkeypatch.setattr(capture_service, "default_manager", manager)
    monkeypatch.setattr(manager_module, "default_manager", manager)
    yield manager
    manager.stop_all(timeout=2)


@pytest.fixture
def registry():
    reg = Registry()
    tools_read.register_all(reg)
    tools_capture.register_all(reg)
    return reg


def _wait_running(manager, session_id, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if manager.get(session_id).status()["state"] == "running":
            return
        time.sleep(0.05)
    raise AssertionError("fake capture never reached running")


def _read_calls():
    tap = {"tap": "a.tap"}
    return [
        ("list_supported_protocols", {}),
        ("list_protocols", tap),
        ("get_digest", tap),
        ("get_digest", {**tap, "format": "md"}),
        ("get_digest", {**tap, "attribute": True, "masvs": True}),
        ("list_endpoints", {**tap, "limit": 1}),
        ("get_flow", {**tap, "ref": "f1"}),
        ("get_flow", {**tap, "ref": "f1", "fields": ["flow"]}),
        ("list_findings", {**tap, "limit": 1}),
        ("find_values", {**tap, "values": [f"email={EMAIL}", "nope-not-there"]}),
        ("diff", {"tap_a": "a.tap", "tap_b": "b.tap"}),
        ("diff", {"tap_a": "a.tap", "tap_b": "b.tap", "format": "md"}),
        ("export", {**tap, "format": "har", "out": "out/a.har"}),
        ("list_devices", {}),
        ("list_apps", {"device": "emulator-5556", "limit": 1}),
        ("discover_processes", {"package": TARGET, "device": "emulator-5556",
                                "write_profile": "profile.json"}),
    ]


def _representative_results(registry, ctx, manager):
    """``(tool, result)`` pairs covering every registered tool at least once."""
    results = [(name, registry.call(name, params, context=ctx)) for name, params in _read_calls()]
    started = registry.call("start_capture", {"target": "app", "duration_s": 30}, context=ctx)
    sid = started["session_id"]
    results.append(("start_capture", started))
    results.append(("mark_phase", registry.call("mark_phase", {"session_id": sid, "label": "login"},
                                                context=ctx)))
    _wait_running(manager, sid)
    session = {"session_id": sid}
    results.append(("capture_status", registry.call("capture_status", session, context=ctx)))
    results.append(("stop_capture", registry.call("stop_capture", session, context=ctx)))
    results.append(("list_sessions", registry.call("list_sessions", {}, context=ctx)))
    return results


def _assert_conforms(registry, name, result):
    schema = mcp_server.output_schema(registry.get(name))
    assert schema is not None, f"{name}: no outputSchema published"
    errors = [f"{list(e.absolute_path)}: {e.message}"
              for e in jsonschema.Draft202012Validator(schema).iter_errors(result)]
    assert not errors, (name, errors)


def test_every_tool_result_conforms_to_its_output_schema(registry, root, fake_devices, fake_manager):
    ctx = ToolContext(root=root)
    results = _representative_results(registry, ctx, fake_manager)
    assert {name for name, _ in results} == set(registry.names())
    for name, result in results:
        _assert_conforms(registry, name, result)


def test_truncated_results_still_conform(registry, root, fake_devices):
    """``capped_json`` adds ``truncated``/``truncated_fields`` and halves lists: still valid."""
    ctx = ToolContext(root=root, max_response_bytes=TINY_RESPONSE_BYTES)
    for name, params in _read_calls():
        if name in {"export", "discover_processes"}:
            continue  # file-writing tools: covered above; their results are tiny
        result = registry.call(name, params, context=ctx)
        _assert_conforms(registry, name, result)


@pytest.mark.parametrize("spec", process_registry.specs(), ids=lambda spec: spec.name)
def test_published_output_schema_is_a_valid_object_schema(spec):
    tool = mcp_server.tool_definition(spec)
    assert tool.output_schema is not None, f"{spec.name}: outputSchema omitted"
    jsonschema.Draft202012Validator.check_schema(tool.output_schema)
    assert tool.output_schema["type"] == "object"
    assert not {"oneOf", "anyOf", "allOf"} & set(tool.output_schema)


@pytest.mark.parametrize("schema", [
    None,
    {"type": "array", "items": {"type": "string"}},
    {"type": "object", "oneOf": [{"required": ["a"]}, {"required": ["b"]}]},
    {"properties": {"a": {"type": "string"}}},
])
def test_non_object_result_schema_is_not_published(schema):
    from friTap.agent_api.registry import ToolSpec

    spec = ToolSpec("odd", "Odd result.", {"type": "object"}, lambda p, c: {}, "read",
                    result_schema=schema)
    assert mcp_server.output_schema(spec) is None
    assert mcp_server.tool_definition(spec).output_schema is None
