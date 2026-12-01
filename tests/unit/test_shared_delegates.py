"""--include-shared-delegates: shared system processes are captured, but strictly apart from the target.

Keys/data of a ``shared_system`` origin become SharedDelegate* events, which the
exact-type EventBus keeps away from the main keylog/pcap/flows and capture tracking;
only ``<keylog>.shared`` (and the redacting JSONL catch-alls) see them.
"""

from __future__ import annotations

import io
import json
import logging
from types import SimpleNamespace
from unittest import mock

import pytest

from friTap import friTap as cli
from friTap.android_discovery import profile_from_dict
from friTap.cli_config import _apply_profile_flags
from friTap.config import FriTapConfig
from friTap.events import (
    SHARED_SYSTEM_ROLE,
    DatalogEvent,
    EventBus,
    KeylogEvent,
    SharedDelegateDatalogEvent,
    SharedDelegateKeylogEvent,
    as_shared_delegate_event,
    is_shared_delegate_origin,
)
from friTap.legacy import profile_capture as pc
from friTap.legacy.ssl_logger_core import SSL_Logger
from friTap.message_router import MessageRouter
from friTap.output.factory import OutputHandlerFactory
from friTap.output.jsonl_handler import JsonlOutputHandler
from friTap.output.jsonl_stdout_handler import JsonlStdoutHandler, event_type_name
from friTap.output.keylog_handler import KeylogOutputHandler
from friTap.output.keylog_paths import shared_delegate_keylog_path
from friTap.output.shared_delegate_keylog_handler import (
    SharedKeylogOutputHandler,
    shared_delegate_header,
)
from friTap.protocols.registry import create_default_registry

from .test_android_discovery import GEMINI_PROFILE

TARGET = "com.google.android.apps.bard"
GOOGLEAPP = "com.google.android.googlequicksearchbox:googleapp"
SHARED = "com.google.android.gms.persistent"
SECRET = "c" * 96
LINE = f"CLIENT_RANDOM {'a' * 64} {SECRET}"
SHARED_ORIGIN = {"pid": 900, "process": SHARED, "role": SHARED_SYSTEM_ROLE}


def _keylog_formatter():
    return create_default_registry().get("tls").keylog_formatter()


# --- event re-typing -----------------------------------------------------------

class TestAsSharedDelegateEvent:
    def test_keylog_from_shared_origin_is_retyped(self):
        event = as_shared_delegate_event(KeylogEvent(key_data=LINE, process_origin=SHARED_ORIGIN))
        assert type(event) is SharedDelegateKeylogEvent
        assert event.key_data == LINE and event.process_origin == SHARED_ORIGIN

    def test_datalog_keeps_its_fields(self):
        event = as_shared_delegate_event(DatalogEvent(
            data=b"x", dst_port=443, direction="write", process_origin=SHARED_ORIGIN))
        assert type(event) is SharedDelegateDatalogEvent
        assert (event.data, event.dst_port, event.direction) == (b"x", 443, "write")

    @pytest.mark.parametrize("role", ["target", "delegate", "child", None])
    def test_other_roles_unchanged(self, role):
        event = KeylogEvent(key_data=LINE, process_origin={"pid": 1, "process": "p", "role": role})
        assert as_shared_delegate_event(event) is event

    def test_no_origin_unchanged(self):
        event = KeylogEvent(key_data=LINE)
        assert as_shared_delegate_event(event) is event

    def test_non_key_events_unchanged(self):
        from friTap.events import ConsoleEvent
        event = ConsoleEvent(message="hi", process_origin=SHARED_ORIGIN)
        assert as_shared_delegate_event(event) is event

    def test_cancel_flag_survives(self):
        event = KeylogEvent(key_data=LINE, process_origin=SHARED_ORIGIN)
        event.cancel()
        assert as_shared_delegate_event(event).cancelled

    def test_is_shared_delegate_origin(self):
        assert is_shared_delegate_origin(SHARED_ORIGIN)
        assert not is_shared_delegate_origin(None)
        assert not is_shared_delegate_origin({"role": "target"})


class _Bus:
    def __init__(self):
        self.events = []

    def emit(self, event):
        self.events.append(event)


def _route(payload, data=b""):
    bus = _Bus()
    MessageRouter(bus, active_protocol=["auto"]).route(payload, data)
    return bus.events


class TestRouterSwitchesClassByRole:
    def test_shared_keylog(self):
        events = _route({"contentType": "keylog", "keylog": LINE, "protocol": "tls",
                         "process_origin": SHARED_ORIGIN})
        assert [type(e) for e in events] == [SharedDelegateKeylogEvent]
        assert events[0].process_origin["role"] == SHARED_SYSTEM_ROLE

    def test_shared_datalog(self):
        events = _route({"contentType": "datalog", "function": "SSL_write", "protocol": "tls",
                         "process_origin": SHARED_ORIGIN}, b"GET /")
        assert [type(e) for e in events] == [SharedDelegateDatalogEvent]

    @pytest.mark.parametrize("role", ["target", "delegate", "sibling"])
    def test_other_roles_stay_plain(self, role):
        origin = {"pid": 5, "process": GOOGLEAPP, "role": role}
        events = _route({"contentType": "keylog", "keylog": LINE, "protocol": "tls",
                         "process_origin": origin})
        assert [type(e) for e in events] == [KeylogEvent]


# --- output handlers ------------------------------------------------------------

class TestMainHandlersIgnoreSharedEvents:
    def test_main_keylog_ignores_shared_keys(self, tmp_path):
        path = tmp_path / "keys.log"
        bus = EventBus()
        handler = KeylogOutputHandler(str(path), formatter=_keylog_formatter())
        handler.setup(bus)
        bus.emit(SharedDelegateKeylogEvent(key_data=LINE, process_origin=SHARED_ORIGIN))
        handler.close()
        assert not path.exists()

    def test_capture_tracking_not_set_by_shared_keys(self):
        logger = SSL_Logger.__new__(SSL_Logger)
        logger._event_bus = EventBus()
        logger._init_capture_tracking()
        logger._event_bus.emit(SharedDelegateKeylogEvent(key_data=LINE,
                                                         process_origin=SHARED_ORIGIN))
        logger._event_bus.emit(SharedDelegateDatalogEvent(data=b"x",
                                                          process_origin=SHARED_ORIGIN))
        assert not logger._captured_any_secret
        assert not logger._captured_transport_secret
        assert not logger._captured_any_data


class TestSharedKeylogOutputHandler:
    def _emit(self, path, *events, target=TARGET):
        bus = EventBus()
        handler = SharedKeylogOutputHandler(str(path), formatter=_keylog_formatter(),
                                            target=target)
        handler.setup(bus)
        for event in events:
            bus.emit(event)
        handler.close()

    def test_writes_header_and_deduplicated_keys(self, tmp_path):
        path = tmp_path / "keys.log.shared"
        shared = SharedDelegateKeylogEvent(key_data=LINE, process_origin=SHARED_ORIGIN)
        self._emit(path, shared, shared)
        lines = path.read_text().splitlines()
        assert lines == [f"# friTap shared delegates: not attributable to {TARGET}", LINE]

    def test_ignores_plain_keylog_events(self, tmp_path):
        path = tmp_path / "keys.log.shared"
        self._emit(path, KeylogEvent(key_data=LINE))
        assert not path.exists()

    def test_header_escapes_control_characters(self):
        header = shared_delegate_header("evil\napp")
        assert "\n" not in header and header.startswith("# friTap shared delegates")

    def test_path_suffix(self):
        assert shared_delegate_keylog_path("/x/keys.log") == "/x/keys.log.shared"


class TestJsonlCatchAllRedaction:
    def _record(self, include_keys):
        handler = JsonlOutputHandler("unused.jsonl", include_key_material=include_keys)
        return handler._build_record(SharedDelegateKeylogEvent(key_data=LINE,
                                                               process_origin=SHARED_ORIGIN))

    def test_shared_keys_redacted_without_opt_in(self):
        record = self._record(include_keys=False)
        assert record["redacted"] is True
        assert SECRET not in json.dumps(record)

    def test_shared_keys_kept_with_opt_in(self):
        assert self._record(include_keys=True)["key_data"] == LINE

    def test_stdout_stream_type_and_redaction(self):
        stream = io.StringIO()
        handler = JsonlStdoutHandler(stream=stream)
        bus = EventBus()
        handler.setup(bus)
        bus.emit(SharedDelegateKeylogEvent(key_data=LINE, process_origin=SHARED_ORIGIN))
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        shared = [r for r in records if r.get("event") == "SharedDelegateKeylogEvent"]
        assert shared and shared[0]["type"] == "shared_delegate_keylog"
        assert shared[0]["redacted"] is True and SECRET not in stream.getvalue()

    def test_type_names(self):
        assert event_type_name("SharedDelegateDatalogEvent") == "shared_delegate_data"


# --- factory wiring -------------------------------------------------------------

def _config(tmp_path, keylog=True, include=True):
    config = FriTapConfig.from_legacy_params(
        app=TARGET, keylog=str(tmp_path / "keys.log") if keylog else None)
    config.device.include_shared_delegates = include
    return config


def _handlers(config):
    handlers, live_info = OutputHandlerFactory.create_handlers(
        config, None, None, {}, logging.getLogger("test.shared"), create_default_registry())
    return [h for h in handlers if isinstance(h, SharedKeylogOutputHandler)], live_info


class TestFactoryWiring:
    def test_flag_and_keylog_add_shared_handler(self, tmp_path):
        config = _config(tmp_path)
        config.protocol = "tls"
        config.protocols = ["tls"]
        shared, live_info = _handlers(config)
        assert [h._path for h in shared] == [str(tmp_path / "keys.log.shared")]
        assert live_info["shared_delegate_keylogs"] == {"tls": str(tmp_path / "keys.log.shared")}

    def test_no_handler_without_flag(self, tmp_path):
        assert _handlers(_config(tmp_path, include=False))[0] == []

    def test_no_handler_and_info_without_keylog(self, tmp_path, caplog):
        with caplog.at_level(logging.INFO, logger="test.shared"):
            shared, _ = _handlers(_config(tmp_path, keylog=False))
        assert shared == [] and "not written anywhere" in caplog.text


# --- CLI and config -------------------------------------------------------------

class TestCliAndConfig:
    def _validate(self, argv):
        parser = cli.build_capture_parser()
        cli._validate_profile_capture_options(parser.parse_args(argv), parser)

    @pytest.mark.parametrize("argv", [
        ["-m", "--include-shared-delegates", "app"],
        ["-m", "--also-package", "a.b", "--include-shared-delegates", "app"],
        ["--include-shared-delegates", "app"],
    ])
    def test_requires_profile_or_discover(self, argv):
        with pytest.raises(SystemExit):
            self._validate(argv)

    @pytest.mark.parametrize("extra", [["--profile", "p.json"], ["--discover", "5"]])
    def test_valid_with_profile_or_discover(self, extra):
        self._validate(["-m", *extra, "--include-shared-delegates", "app"])

    def test_flag_reaches_device_config(self):
        parsed = cli.build_capture_parser().parse_args(
            ["-m", "--profile", "p.json", "--include-shared-delegates", TARGET])
        device = FriTapConfig.from_legacy_params(app=TARGET).device
        _apply_profile_flags(device, parsed)
        assert device.include_shared_delegates is True

    def test_default_off(self):
        device = FriTapConfig.from_legacy_params(app=TARGET).device
        _apply_profile_flags(device, cli.build_capture_parser().parse_args(["-m", TARGET]))
        assert device.include_shared_delegates is False


# --- workflow -------------------------------------------------------------------

@pytest.fixture
def profile():
    return profile_from_dict(GEMINI_PROFILE)


def _workflow(profile, include_shared, ps=""):
    commands = []

    def shell(cmd):
        commands.append(cmd)
        return ps

    ssl_logger = mock.Mock(target_app=TARGET)
    ssl_logger._config.output.keylog = "keys.log"
    ssl_logger.tracked_child_pids.return_value = set()
    workflow = pc.ProfileCaptureWorkflow(ssl_logger, profile, [], shell,
                                         include_shared=include_shared)
    return workflow, ssl_logger, commands


PS_ALL = f"PID NAME\n18278 {TARGET}\n18124 {GOOGLEAPP}\n900 {SHARED}\n"


class TestWorkflow:
    def test_shared_attached_only_with_flag(self, profile):
        workflow, ssl_logger, _ = _workflow(profile, include_shared=False, ps=PS_ALL)
        workflow.attach_survivors()
        ssl_logger.instrument_running.assert_called_once_with(18124, GOOGLEAPP, "delegate")

    def test_shared_attached_with_shared_system_role(self, profile, caplog):
        workflow, ssl_logger, _ = _workflow(profile, include_shared=True, ps=PS_ALL)
        with caplog.at_level(logging.WARNING, logger="friTap.profile_capture"):
            workflow.attach_survivors()
        assert ssl_logger.instrument_running.call_args_list == [
            mock.call(18124, GOOGLEAPP, "delegate"),
            mock.call(900, SHARED, SHARED_SYSTEM_ROLE)]
        assert "keys.log.shared" in caplog.text and "NOT attributable" in caplog.text

    def test_dead_or_tracked_shared_not_attached(self, profile):
        workflow, ssl_logger, _ = _workflow(profile, include_shared=True,
                                            ps=f"900 {SHARED}\n")
        ssl_logger.tracked_child_pids.return_value = {900}
        workflow.attach_survivors()
        ssl_logger.instrument_running.assert_not_called()

    def test_shared_never_gated_nor_force_stopped(self, profile):
        workflow, ssl_logger, commands = _workflow(profile, include_shared=True)
        workflow.prepare(enable_gating=lambda: None)
        gated = ssl_logger.add_spawn_packages.call_args.args
        assert "com.google.android.gms" not in gated
        assert not any("com.google.android.gms" in cmd for cmd in commands
                       if cmd.startswith("am force-stop"))

    def test_prepare_tags_shared_processes_only_with_flag(self, profile):
        for include, expected in ((True, SHARED_SYSTEM_ROLE), (False, None)):
            workflow, ssl_logger, _ = _workflow(profile, include_shared=include)
            workflow.prepare(enable_gating=lambda: None)
            roles = ssl_logger.set_process_roles.call_args.args[0]
            assert roles.get(SHARED) == expected and roles[GOOGLEAPP] == "delegate"

    def test_summary_mentions_shared_capture(self, profile):
        lines = pc.summary_lines(profile, [TARGET], include_shared=True)
        assert any(SHARED in line and "<keylog>.shared" in line for line in lines)
        default = pc.summary_lines(profile, [TARGET])
        assert any(SHARED in line and "reported only" in line for line in default)

    def test_for_logger_reads_the_flag(self, profile, monkeypatch):
        config = FriTapConfig.from_legacy_params(app=TARGET)
        config.device.profile_path = "p.json"
        config.device.include_shared_delegates = True
        monkeypatch.setattr(pc, "load_profile", lambda path: profile)
        monkeypatch.setattr(pc, "make_adb_shell", lambda serial: lambda cmd: "")
        ssl_logger = SimpleNamespace(mobile="emulator-5556", _config=config, target_app=TARGET,
                                     spawn=False)
        workflow = pc.ProfileCaptureWorkflow.for_logger(ssl_logger)
        assert workflow.include_shared is True
