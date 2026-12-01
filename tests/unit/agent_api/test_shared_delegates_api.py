"""start_capture include_shared_delegates: refused unless the server allows it, then passed to the child."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from friTap.agent_api import ToolContext, ToolError, tools_capture
from friTap.agent_api.adapters.server_options import add_server_options, build_context
from friTap.agent_api.capture.manager import SessionManager
from friTap.agent_api.capture.runner import CaptureRequest, build_argv, validate_request
from friTap.agent_api.registry import Registry
from friTap.agent_api.services import capture as capture_service

from .test_process_discovery import DELEGATE, PROFILE, TARGET

FLAG = "--include-shared-delegates"


class _NoopSession:
    def __init__(self, session_id, request, argv):
        self.session_id, self.request, self.argv = session_id, request, argv

    def start(self):
        pass

    def is_running(self):
        return False


@pytest.fixture
def root(tmp_path):
    path = tmp_path / "root"
    path.mkdir()
    (path / "bard.json").write_text(json.dumps(PROFILE))
    return path


@pytest.fixture
def manager():
    return SessionManager(command=["fritap"], session_factory=_NoopSession)


def _request(**params):
    return capture_service.request_from_params({"target": TARGET, "device": "usb", **params})


def test_request_maps_the_param():
    assert _request(include_shared_delegates=True).include_shared_delegates is True
    assert _request().include_shared_delegates is False


def test_refused_without_server_flag(manager, root):
    with pytest.raises(ToolError) as info:
        manager.start(_request(profile="bard.json", include_shared_delegates=True),
                      ToolContext(root=root))
    assert info.value.error_type == "forbidden"
    assert "--allow-shared-delegates" in info.value.hint
    assert info.value.extra["param"] == "include_shared_delegates"


def test_passed_through_with_server_flag(manager, root):
    ctx = ToolContext(root=root, allow_shared_delegates=True)
    session = manager.start(_request(profile="bard.json", include_shared_delegates=True), ctx)
    assert FLAG in session.argv
    assert session.argv.index(FLAG) < session.argv.index("--")


def test_not_in_argv_by_default(manager, root):
    session = manager.start(_request(profile="bard.json"), ToolContext(root=root))
    assert FLAG not in session.argv


def test_needs_a_profile():
    with pytest.raises(ToolError) as info:
        validate_request(_request(include_shared_delegates=True))
    assert info.value.extra["param"] == "include_shared_delegates"


def test_rejected_for_ebpf():
    req = CaptureRequest(target="123", session_dir=Path("."), backend="ebpf", spawn=False,
                         protocols=("tls",), include_shared_delegates=True)
    with pytest.raises(ToolError) as info:
        validate_request(req)
    assert info.value.extra["param"] == "include_shared_delegates"


def test_allow_list_covers_shared_packages(manager, root):
    ctx = ToolContext(root=root, allow_targets=(TARGET, DELEGATE), allow_shared_delegates=True)
    assert manager.start(_request(profile="bard.json"), ctx)
    with pytest.raises(ToolError) as info:
        manager.start(_request(profile="bard.json", include_shared_delegates=True), ctx)
    assert info.value.error_type == "forbidden" and "android" in info.value.error


def test_build_argv_appends_flag():
    req = CaptureRequest(target=TARGET, session_dir=Path("s"), device="usb",
                         profile="/p.json", include_shared_delegates=True)
    assert FLAG in build_argv(req, command=["fritap"])


@pytest.mark.parametrize("argv,expected", [([], False), (["--allow-shared-delegates"], True)])
def test_server_option_builds_context(argv, expected):
    parser = argparse.ArgumentParser()
    add_server_options(parser)
    assert build_context(parser.parse_args(argv)).allow_shared_delegates is expected


def test_tool_schema_has_the_param():
    registry = Registry()
    tools_capture.register_all(registry)
    params = registry.get("start_capture").params_schema["properties"]
    assert params["include_shared_delegates"]["type"] == "boolean"
