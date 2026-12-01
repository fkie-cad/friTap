"""SSL_Logger's process-discovery hint: transport-key flag, exit hint, live timer, pointer line."""

import io
import json
import logging
import types

import pytest

from friTap.discovery_hints import EARLY_EXIT_POINTER, LIVE_HINT_DELAY_SECONDS
from friTap.events import EventBus, HintEvent, KeylogEvent
from friTap.output.jsonl_stdout_handler import JsonlStdoutHandler, event_type_name
from friTap.ssl_logger import SSL_Logger

GEMINI = "com.google.android.apps.bard"


class _Recorder(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class FakeTimer:
    """Stands in for threading.Timer: records arguments, fires on demand."""

    instances = []

    def __init__(self, seconds, callback):
        self.seconds, self.callback = seconds, callback
        self.started = self.cancelled = False
        self.daemon = False
        FakeTimer.instances.append(self)

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


class NoFridaDevice:
    """A device whose Frida query must never run (teardown uses the cache)."""

    id = "emulator-5556"

    def query_system_parameters(self):
        raise AssertionError("teardown must not call Frida")


def _make_logger(*, android=True, mobile="emulator-5556", profile=False, json_stream=False,
                 pid=4242):
    obj = SSL_Logger.__new__(SSL_Logger)
    obj.logger = logging.getLogger("test.discovery.main")
    obj.special_logger = logging.getLogger("test.discovery.special")
    for log in (obj.logger, obj.special_logger):
        log.setLevel(logging.DEBUG)
        log.handlers = [_Recorder()]
        log.propagate = False
    obj._config = types.SimpleNamespace(
        target=GEMINI, target_argv=None,
        device=types.SimpleNamespace(mobile=mobile, spawn=True, device_id=None,
                                     profile_capture_requested=profile),
        output=types.SimpleNamespace(json_stream=json_stream),
    )
    obj._android_target_cached = android
    obj.device = NoFridaDevice()
    obj.pid = pid
    obj.running = True
    obj._tui_mode = False
    obj._event_bus = EventBus()
    obj._captured_any_secret = False
    obj._captured_transport_secret = False
    FakeTimer.instances = []
    obj._live_hint_timer_factory = FakeTimer
    return obj


def _special(obj):
    return obj.special_logger.handlers[0].lines


def _main(obj):
    return obj.logger.handlers[0].lines


def _hint_events(obj):
    seen = []
    obj._event_bus.subscribe(HintEvent, seen.append)
    return seen


class TestTransportFlag:
    def test_tls_key_sets_flag(self):
        obj = _make_logger()
        obj._on_keylog_captured(KeylogEvent(key_data="CLIENT_RANDOM a b", protocol="tls"))
        assert obj._captured_transport_secret and obj._captured_any_secret

    @pytest.mark.parametrize("protocol", ["memscan", "scan_candidate"])
    def test_scan_findings_do_not_set_flag(self, protocol):
        obj = _make_logger()
        obj._on_keylog_captured(KeylogEvent(protocol=protocol))
        assert obj._captured_any_secret
        assert not obj._captured_transport_secret


class TestEmitDiscoveryHint:
    def test_fires_once_with_event(self):
        obj = _make_logger()
        events = _hint_events(obj)
        obj._capture_started_at = None
        obj._emit_discovery_hint()
        obj._emit_discovery_hint()
        assert len(events) == 1
        assert events[0].code == "no_keys"
        assert any(GEMINI in s and "--discover 30" in s for s in events[0].suggestions)
        printed = "\n".join(_special(obj))
        assert printed.count("[Hint] No TLS keys were captured") == 1
        assert "  -> fritap -m emulator-5556 --discover 30 --discover-baseline 5 -k keys.log -s " + GEMINI in printed

    def test_early_exit_code(self):
        obj = _make_logger()
        events = _hint_events(obj)
        obj._death_before_capture = True
        obj._emit_discovery_hint()
        assert events[0].code == "target_exited_early"

    def test_short_capture_is_early_exit(self):
        import time
        obj = _make_logger()
        events = _hint_events(obj)
        obj._capture_started_at = time.monotonic() - 3
        obj._emit_discovery_hint()
        assert events[0].code == "target_exited_early"

    @pytest.mark.parametrize("kwargs", [
        {"profile": True}, {"android": False}, {"android": None}, {"mobile": False}, {"pid": None},
    ])
    def test_silent_when_not_applicable(self, kwargs):
        obj = _make_logger(**kwargs)
        events = _hint_events(obj)
        obj._emit_discovery_hint()
        assert events == [] and _special(obj) == []

    def test_silent_with_transport_key(self):
        obj = _make_logger()
        events = _hint_events(obj)
        obj._on_keylog_captured(KeylogEvent(protocol="tls"))
        obj._emit_discovery_hint()
        assert events == []

    def test_silent_after_instrumentation_failure(self):
        # Seen on emulator-5556: Chrome's agent load failed ("connection is closed") and the
        # hint wrongly suggested discovery. friTap's own failure must not point there.
        obj = _make_logger()
        events = _hint_events(obj)
        obj._instrumentation_failed = True
        obj._emit_discovery_hint()
        assert events == [] and _special(obj) == []

    def test_resume_uninstrumented_spawn_marks_failure(self):
        obj = _make_logger()
        obj._config.device.spawn = True
        obj._death_before_capture = False
        obj._resume_suspended = lambda pid: None
        obj._resume_uninstrumented_spawn()
        assert obj._instrumentation_failed is True

    def test_profile_capture_active_counts_as_profile(self):
        obj = _make_logger()
        obj._profile_capture_active = True
        events = _hint_events(obj)
        obj._emit_discovery_hint()
        assert events == []

    def test_uses_cache_without_frida(self):
        obj = _make_logger(android=None)
        del obj._android_target_cached  # never computed: treated as not Android, no query
        obj._emit_discovery_hint()  # NoFridaDevice raises if queried
        assert _special(obj) == []

    def test_serial_from_device_id_when_mobile_is_true(self):
        obj = _make_logger(mobile=True)
        events = _hint_events(obj)
        obj._emit_discovery_hint()
        assert "-m emulator-5556 " in events[0].suggestions[0]

    def test_close_output_handlers_emits_before_closing(self):
        obj = _make_logger()
        order = []
        obj._event_bus.subscribe(HintEvent, lambda e: order.append("hint"))
        obj._handlers_active = True
        obj._graceful_detach_outcome = None
        obj._output_handlers = [types.SimpleNamespace(close=lambda: order.append("close"))]
        obj.close_output_handlers()
        assert order == ["hint", "close"]


class TestPrewarm:
    def test_prewarm_caches_android(self):
        obj = _make_logger()
        del obj._android_target_cached
        obj.device = types.SimpleNamespace(
            id="x", query_system_parameters=lambda: {"os": {"id": "android"}})
        obj._prewarm_android_target_cache()
        assert obj._android_target_cached is True

    def test_prewarm_skipped_without_mobile(self):
        obj = _make_logger(mobile=False)
        del obj._android_target_cached
        obj._prewarm_android_target_cache()  # NoFridaDevice would raise if queried
        assert getattr(obj, "_android_target_cached", None) is None

    def test_prewarm_never_raises(self):
        obj = _make_logger()
        del obj._android_target_cached
        obj._is_android_target = lambda: (_ for _ in ()).throw(RuntimeError("boom"))
        obj._prewarm_android_target_cache()


class TestLiveHint:
    def test_timer_armed_on_capture_start(self):
        obj = _make_logger()
        obj._on_capture_started()
        timer = FakeTimer.instances[-1]
        assert timer.started and timer.daemon
        assert timer.seconds == LIVE_HINT_DELAY_SECONDS
        assert obj._capture_started_at is not None

    def test_fires_one_liner_when_no_key(self):
        obj = _make_logger()
        obj._on_capture_started()
        FakeTimer.instances[-1].callback()
        assert _special(obj) == [
            f"[Hint] No TLS keys yet from {GEMINI} after 30 s. If the app hands off to "
            "another process, stop (Ctrl+C) and re-run with --discover 30 (details at exit)."]

    def test_cancelled_on_first_transport_key(self):
        obj = _make_logger()
        obj._on_capture_started()
        timer = FakeTimer.instances[-1]
        obj._on_keylog_captured(KeylogEvent(protocol="tls"))
        assert timer.cancelled
        timer.callback()  # a race-fired callback stays silent
        assert _special(obj) == []

    def test_memscan_key_does_not_cancel(self):
        obj = _make_logger()
        obj._on_capture_started()
        obj._on_keylog_captured(KeylogEvent(protocol="memscan"))
        assert not FakeTimer.instances[-1].cancelled

    def test_cancelled_at_teardown(self):
        obj = _make_logger()
        obj._on_capture_started()
        obj._emit_discovery_hint()
        assert FakeTimer.instances[0].cancelled

    @pytest.mark.parametrize("setup", [
        lambda o: setattr(o, "_tui_mode", True),
        lambda o: setattr(o, "live_hints_enabled", False),
        lambda o: setattr(o._config.output, "json_stream", True),
        lambda o: setattr(o._config.device, "profile_capture_requested", True),
        lambda o: setattr(o, "_android_target_cached", False),
    ])
    def test_not_armed(self, setup):
        obj = _make_logger()
        setup(obj)
        obj._on_capture_started()
        assert FakeTimer.instances == []

    def test_start_capture_arms_timer(self):
        obj = _make_logger()
        obj.start_capture()
        assert obj.capture_started()
        assert FakeTimer.instances and FakeTimer.instances[0].started


class TestEarlyExitPointer:
    def test_pointer_once_when_hint_applies(self):
        obj = _make_logger()
        obj._log_early_exit_discovery_pointer()
        obj._log_early_exit_discovery_pointer()
        assert _main(obj).count(EARLY_EXIT_POINTER) == 1
        assert EARLY_EXIT_POINTER == (
            "  -> This app may hand its traffic to another process; see the [Hint] below.")

    def test_no_pointer_with_profile(self):
        obj = _make_logger(profile=True)
        obj._log_early_exit_discovery_pointer()
        assert EARLY_EXIT_POINTER not in _main(obj)

    def test_death_before_capture_keeps_text_and_adds_pointer(self, monkeypatch):
        obj = _make_logger()
        obj._exit_status = 0
        obj._EXIT_STATUS_LOCK = __import__("threading").Lock()
        obj.remote_message_limit_hint_for = lambda cause: None
        obj._report_death_before_capture("detached: process-terminated")
        lines = _main(obj)
        assert any("went away before the capture started" in line for line in lines)
        assert lines[-1] == EARLY_EXIT_POINTER


class TestHintStream:
    def test_type_name(self):
        assert event_type_name("HintEvent") == "hint"

    def test_jsonl_stdout_record(self):
        buffer = io.StringIO()
        handler = JsonlStdoutHandler(stream=buffer)
        bus = EventBus()
        handler.setup(bus)
        bus.emit(HintEvent(code="no_keys", message="m", suggestions=["a"]))
        records = [json.loads(line) for line in buffer.getvalue().splitlines()]
        hint = next(r for r in records if r["type"] == "hint")
        assert hint["code"] == "no_keys" and hint["suggestions"] == ["a"]
        assert hint["event"] == "HintEvent"
