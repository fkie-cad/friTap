"""TUI process-discovery guidance: pure helpers, texts, handler counter and controller wiring.

The capture controller is exercised with lightweight stubs (like
test_tui_capture_restart.py); the wizard modal has its own pilot tests.
"""

from __future__ import annotations

import os
import threading
import types
from unittest.mock import MagicMock

import pytest

pytest.importorskip("textual")

from friTap.tui import discovery_texts as texts  # noqa: E402
from friTap.tui.discovery_guidance import (  # noqa: E402
    DiscoveryCancelled,
    DiscoverySnapshot,
    apply_snapshot_for_profile_restart,
    default_profile_path,
    discovery_available,
    discovery_unavailable_reason,
    filtered_document,
    make_cancellable_sleep,
    mode_config,
    mode_display,
    profile_active,
    selectable_rows,
    selected_identifier,
    shared_rows,
    should_offer_at_end,
    should_show_live_hint,
    snapshot_from_state,
    spawn_target_package,
)

PKG = "com.google.android.apps.bard"
DELEGATE = "com.google.android.googlequicksearchbox:search"


def sample_document() -> dict:
    return {
        "schema": "tlslibhunter.profile/1",
        "target_package": PKG,
        "gate_packages": [PKG, "com.google.android.googlequicksearchbox"],
        "process_patterns": [PKG, DELEGATE],
        "candidates": [
            {"pid": 100, "process": PKG, "package": PKG, "role": "target"},
            {"pid": 200, "process": DELEGATE, "package": "com.google.android.googlequicksearchbox",
             "role": "delegate", "confirmed": True},
            {"pid": 300, "process": "com.google.android.gms:persistent",
             "package": "com.google.android.gms", "role": "delegate",
             "evidence": ["[red]new socket\x1b[0m"]},
            {"pid": 1, "process": "system_server", "package": "android",
             "role": "shared_system"},
        ],
        "gaps": [{"code": "maps_unavailable", "detail": "pid 300"}],
    }


def android_state(**overrides):
    values = dict(device_platform="android", device_type="usb", target_package=PKG,
                  target=PKG, spawn=True, device_id="SERIAL1", pcap_path="", keylog_path="",
                  live=False, live_mode="", full_capture=False, owner_capture=False,
                  profile_path="", also_packages=[])
    values.update(overrides)
    return types.SimpleNamespace(**values)


# ---------------------------------------------------------------------------
# Gate
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("platform, dtype, package, active, expected", [
    ("android", "usb", PKG, False, True),
    ("android", "usb", PKG, True, False),
    ("android", "remote", PKG, False, False),
    ("android", "local", PKG, False, False),
    ("ios", "usb", PKG, False, False),
    ("linux", "local", PKG, False, False),
    ("android", "usb", "", False, False),
    ("android", "usb", "/usr/bin/curl", False, False),
    ("android", "usb", "com.x:proc", False, False),
])
def test_gate_truth_table(platform, dtype, package, active, expected):
    state = android_state(device_platform=platform, device_type=dtype, target_package=package)
    assert discovery_available(state, profile_active=active) is expected


def test_unavailable_reasons_name_the_missing_piece():
    assert discovery_unavailable_reason(
        android_state(device_type="local"), profile_active=False) == texts.UNAVAILABLE_NOT_ANDROID
    assert discovery_unavailable_reason(
        android_state(target_package=""), profile_active=False) == texts.UNAVAILABLE_NO_PACKAGE
    assert discovery_unavailable_reason(
        android_state(), profile_active=True) == texts.UNAVAILABLE_PROFILE_ACTIVE
    assert discovery_unavailable_reason(android_state(), profile_active=False) is None


def test_profile_active_reads_profile_and_also_packages():
    assert not profile_active(android_state())
    assert profile_active(android_state(profile_path="p.json"))
    assert profile_active(android_state(also_packages=["com.other.app"]))
    assert not profile_active(types.SimpleNamespace())


def test_selected_identifier_and_spawn_package():
    assert selected_identifier(PKG, "Gemini") == PKG
    assert selected_identifier("", PKG) == PKG
    assert selected_identifier("", "Gemini") == ""
    assert selected_identifier("", DELEGATE) == ""
    assert spawn_target_package(PKG) == PKG
    assert spawn_target_package("wine app.exe") == ""


# ---------------------------------------------------------------------------
# Live hint / end offer decisions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("matches, running, keys, expected", [
    (True, True, 0, True),
    (False, True, 0, False),
    (True, False, 0, False),
    (True, True, 3, False),
])
def test_should_show_live_hint(matches, running, keys, expected):
    assert should_show_live_hint(generation_matches=matches, running=running,
                                 tls_key_count=keys) is expected


def _snapshot(**overrides) -> DiscoverySnapshot:
    return snapshot_from_state(android_state(**overrides), capture_mode="keys")


def test_offer_at_end_conditions():
    assert should_offer_at_end(_snapshot(), restart_pending=False)
    assert not should_offer_at_end(_snapshot(), restart_pending=True)
    keyed = snapshot_from_state(android_state(), tls_key_count=2)
    assert not should_offer_at_end(keyed, restart_pending=False)
    assert not should_offer_at_end(_snapshot(device_platform="linux"), restart_pending=False)
    assert not should_offer_at_end(_snapshot(profile_path="p.json"), restart_pending=False)


# ---------------------------------------------------------------------------
# Documents, paths, sleep
# ---------------------------------------------------------------------------

def test_rows_split_selectable_and_shared():
    doc = sample_document()
    rows = selectable_rows(doc)
    assert [r.process for r in rows] == [DELEGATE, "com.google.android.gms:persistent"]
    assert rows[0].detail == "confirmed"
    assert rows[1].detail.startswith("[red]new socket")
    assert [r.process for r in shared_rows(doc)] == ["system_server"]


def test_filtered_document_keeps_target_shared_and_selection():
    doc = sample_document()
    result = filtered_document(doc, [DELEGATE])
    processes = [c["process"] for c in result["candidates"]]
    assert processes == [PKG, DELEGATE, "system_server"]
    assert result["process_patterns"] == [PKG, DELEGATE]
    assert result["gate_packages"] == [PKG, "com.google.android.googlequicksearchbox"]
    assert len(doc["candidates"]) == 4  # input untouched


def test_default_profile_path_uses_keylog_dir_or_cwd(tmp_path):
    keylog = str(tmp_path / "keys.log")
    assert default_profile_path(PKG, keylog) == str(tmp_path / f"{PKG}.profile.json")
    assert default_profile_path(PKG, "", cwd="/work") == os.path.join("/work", f"{PKG}.profile.json")
    assert default_profile_path(PKG, "keys.log", cwd="/work") == os.path.join(
        "/work", f"{PKG}.profile.json")


def test_default_profile_path_sanitizes_name():
    path = default_profile_path("../evil/$(rm -rf)\n", "", cwd="/work")
    name = os.path.basename(path)
    assert os.path.dirname(path) == "/work"
    assert "/" not in name and "$" not in name and "\n" not in name
    assert not name.startswith(".")
    assert default_profile_path("", "", cwd="/w") == os.path.join("/w", "discovery.profile.json")


def test_cancellable_sleep_returns_or_raises():
    cancel = threading.Event()
    sleep = make_cancellable_sleep(cancel)
    sleep(0)  # not cancelled: returns
    cancel.set()
    with pytest.raises(DiscoveryCancelled):
        sleep(10)


def test_apply_snapshot_for_profile_restart_switches_to_spawn():
    state = android_state(target="1234", target_display="Gemini", spawn=False,
                          target_package="", profile_path="", also_packages=["x.y"])
    snap = _snapshot(spawn=False, device_id="SER2")
    apply_snapshot_for_profile_restart(state, snap, "/tmp/p.json")
    assert (state.target, state.target_display, state.spawn) == (PKG, PKG, True)
    assert state.profile_path == "/tmp/p.json" and state.also_packages == []
    assert state.target_package == PKG and state.device_id == "SER2"


def test_mode_config_and_display():
    snap = _snapshot(keylog_path="k.log", pcap_path="c.pcapng", full_capture=True)
    assert mode_config(snap) == {"keylog": "k.log", "pcap": "c.pcapng", "live": False,
                                 "live_mode": "", "full_capture": True, "owner_capture": False}
    assert mode_display("keys") == "Keys Only"
    assert mode_display("full") == "Full Capture"
    assert mode_display("") == "Custom"


# ---------------------------------------------------------------------------
# Texts escape device strings
# ---------------------------------------------------------------------------

HOSTILE = "[@click=app.quit]x[/]\x1b[31m\n"


@pytest.mark.parametrize("builder", [
    texts.live_hint_text, texts.offer_body, texts.nothing_found_text, texts.target_line,
    lambda v: texts.explain_text(v, 5), lambda v: texts.baseline_text(v, 3),
    lambda v: texts.interact_text(v, 3), texts.failed_error_text,
    texts.unavailable_error_text, texts.saved_text, texts.save_failed_text,
    lambda v: texts.candidate_label("delegate", v, 1, v), lambda v: texts.shared_line(v, 1),
    lambda v: texts.gaps_warning([v]),
])
def test_texts_escape_markup_and_controls(builder):
    from textual.content import Content

    text = builder(HOSTILE)
    assert "\x1b" not in text and "\\x1b" in text  # control chars shown escaped
    plain = Content.from_markup(text).plain  # parses: no injected or unbalanced tags
    assert "[@click=app.quit]x[/]" in plain  # shown literally, never a live action


def test_unavailable_error_mentions_pip_command():
    assert "tlsLibHunter>=0.4.2" in texts.unavailable_error_text("missing")


# ---------------------------------------------------------------------------
# Handler counter
# ---------------------------------------------------------------------------

def test_handler_tls_key_count_excludes_memscan():
    from friTap.events import KeylogEvent
    from friTap.tui.handlers import TuiOutputHandler

    handler = TuiOutputHandler(MagicMock())
    handler._on_keylog(KeylogEvent(key_data="CLIENT_RANDOM a b", protocol="tls"))
    handler._on_keylog(KeylogEvent(key_data="", protocol="memscan"))
    handler._on_keylog(KeylogEvent(key_data="", protocol="scan_candidate"))
    assert handler.key_count == 3
    assert handler.tls_key_count == 1


# ---------------------------------------------------------------------------
# build_config / AppState clearing
# ---------------------------------------------------------------------------

def _app_state(**overrides):
    from friTap.tui.app import AppState
    state = AppState(target=PKG, spawn=True, device_type="usb", device_id="SERIAL1",
                     device_platform="android", keylog_path="keys.log")
    for name, value in overrides.items():
        setattr(state, name, value)
    return state


def test_app_state_defaults():
    from friTap.tui.app import AppState
    state = AppState()
    assert (state.target_package, state.profile_path, state.also_packages) == ("", "", [])


def test_build_config_maps_profile_for_android_usb():
    from friTap.tui.capture_controller import CaptureController
    ctrl = CaptureController(types.SimpleNamespace())
    cfg = ctrl.build_config(_app_state(profile_path="/p.json", also_packages=["com.a.b"]))
    assert cfg.device.profile_path == "/p.json"
    assert cfg.device.also_packages == ["com.a.b"]
    assert cfg.device.profile_capture_requested


@pytest.mark.parametrize("overrides", [
    {"device_type": "local", "device_platform": "linux"},
    {"device_type": "usb", "device_platform": "ios"},
])
def test_build_config_ignores_profile_elsewhere(overrides):
    from friTap.tui.capture_controller import CaptureController
    ctrl = CaptureController(types.SimpleNamespace())
    cfg = ctrl.build_config(_app_state(profile_path="/p.json", **overrides))
    assert not cfg.device.profile_capture_requested


def test_build_config_plain_android_capture_is_not_profile_capture():
    from friTap.tui.capture_controller import CaptureController
    cfg = CaptureController(types.SimpleNamespace()).build_config(_app_state())
    assert not cfg.device.profile_capture_requested


def test_clear_target_and_mode_clears_discovery_fields():
    from friTap.tui.capture_session_end import SessionEndMixin
    state = _app_state(target_package=PKG, profile_path="/p.json", also_packages=["a.b"])
    SessionEndMixin._clear_target_and_mode(state)
    assert (state.target_package, state.profile_path, state.also_packages) == ("", "", [])
    assert state.device_platform == "android"  # device info kept


# ---------------------------------------------------------------------------
# Controller stubs
# ---------------------------------------------------------------------------

def _controller(**state_overrides):
    from friTap.tui.capture_controller import CaptureController

    state = android_state(target_display="Gemini", json_path="", protocol="tls",
                          **state_overrides)
    pushed, toasts, timers = [], [], []

    class _Log:
        def __getattr__(self, name):
            return lambda *a, **k: None

    class _Menu:
        def batch_update(self):
            class _CM:
                def __enter__(self): return self
                def __exit__(self, *a): return False
            return _CM()

    app = types.SimpleNamespace(
        push_screen=lambda screen, callback=None: pushed.append((screen, callback)),
        notify=lambda msg, **kw: toasts.append((msg, kw)),
        call_from_thread=lambda fn, *a, **k: fn(*a, **k))
    screen = types.SimpleNamespace(
        app=app, _get_state=lambda: state, _get_activity_log=lambda: _Log(),
        _get_status_bar=lambda: types.SimpleNamespace(update_capture=lambda *a: None,
                                                      update_target=lambda *a: None,
                                                      capture_mode=""),
        _get_menu_panel=lambda: _Menu(), _activate_legacy_view=lambda: None,
        query_one=MagicMock(side_effect=Exception("no widgets")), run_worker=MagicMock(),
        _wizard_guard=lambda: False,
        set_timer=lambda delay, cb: timers.append((delay, cb)) or MagicMock())
    ctrl = CaptureController(screen)
    ctrl._tui_handler = MagicMock(key_count=0, tls_key_count=0)
    ctrl._capture_mode = "keys"
    return ctrl, state, pushed, toasts, timers


def test_session_end_snapshot_taken_before_clearing():
    from friTap.tui.modals.discovery_offer_modal import DiscoveryOfferModal

    ctrl, state, pushed, _toasts, _timers = _controller()
    ctrl._capture_state = ctrl.STATE_STOPPING
    ctrl._on_session_ended({})
    assert state.target_package == ""  # cleared afterwards
    snap = ctrl._last_discovery_snapshot
    assert snap.target_package == PKG and snap.capture_mode == "keys"
    assert snap.device_platform == "android" and snap.tls_key_count == 0
    assert isinstance(pushed[-1][0], DiscoveryOfferModal)


def test_session_end_offer_accept_opens_wizard():
    from friTap.tui.modals.discovery_wizard_modal import DiscoveryWizardModal

    ctrl, _state, pushed, _t, _tm = _controller()
    ctrl._on_session_ended({})
    _offer, callback = pushed[-1]
    callback(True)
    assert isinstance(pushed[-1][0], DiscoveryWizardModal)


@pytest.mark.parametrize("setup", [
    lambda c, s: setattr(c._tui_handler, "tls_key_count", 4),
    lambda c, s: setattr(s, "device_platform", "linux"),
    lambda c, s: setattr(s, "profile_path", "/p.json"),
    lambda c, s: setattr(c, "_restart_after_stop", lambda: None),
])
def test_session_end_no_offer(setup):
    from friTap.tui.modals.discovery_offer_modal import DiscoveryOfferModal

    ctrl, state, pushed, _t, _tm = _controller()
    setup(ctrl, state)
    ctrl._on_session_ended({})
    assert not any(isinstance(s, DiscoveryOfferModal) for s, _cb in pushed)


def test_live_hint_armed_and_fires_only_for_same_running_session():
    ctrl, state, _p, toasts, timers = _controller()
    ctrl._capture_state = ctrl.STATE_RUNNING
    ctrl._session_generation = 7
    ctrl._arm_live_discovery_hint()
    (delay, callback), = timers
    assert delay == 30
    ctrl._session_generation = 8  # a newer session
    callback()
    assert toasts == []
    ctrl._session_generation = 7
    callback()
    assert toasts and toasts[0][1]["severity"] == "warning"
    assert "Press D" in toasts[0][0]


def test_live_hint_not_shown_with_keys_or_when_not_android():
    ctrl, _state, _p, toasts, timers = _controller()
    ctrl._capture_state = ctrl.STATE_RUNNING
    ctrl._arm_live_discovery_hint()
    ctrl._tui_handler.tls_key_count = 1
    timers[0][1]()
    assert toasts == []

    ctrl2, _s, _p2, _t2, timers2 = _controller(device_type="local")
    ctrl2._arm_live_discovery_hint()
    assert timers2 == []


def test_stop_cancels_live_hint_timer():
    ctrl, *_ = _controller()
    timer = MagicMock()
    ctrl._live_hint_timer = timer
    ctrl._capture_state = ctrl.STATE_RUNNING
    ctrl.action_stop_capture()
    timer.stop.assert_called_once()
    assert ctrl._live_hint_timer is None


def test_request_discovery_explains_when_unavailable():
    ctrl, _state, pushed, toasts, _t = _controller(device_type="local")
    ctrl.request_discovery()
    assert pushed == []
    assert toasts[0][0] == texts.UNAVAILABLE_NOT_ANDROID
    assert not ctrl.discovery_action_available()


def test_request_discovery_idle_opens_wizard():
    from friTap.tui.modals.discovery_wizard_modal import DiscoveryWizardModal

    ctrl, _state, pushed, _t, _tm = _controller()
    assert ctrl.discovery_action_available()
    ctrl.request_discovery()
    assert isinstance(pushed[-1][0], DiscoveryWizardModal)


def test_request_discovery_after_session_uses_last_target():
    from friTap.tui.modals.discovery_wizard_modal import DiscoveryWizardModal

    ctrl, state, pushed, _t, _tm = _controller()
    ctrl._tui_handler.tls_key_count = 2  # no offer
    ctrl._on_session_ended({})
    assert state.target_package == ""
    ctrl.request_discovery()
    assert isinstance(pushed[-1][0], DiscoveryWizardModal)
    assert pushed[-1][0]._package == PKG


def test_request_discovery_running_confirms_then_stops():
    from friTap.tui.modals.discovery_offer_modal import DiscoveryOfferModal

    ctrl, _state, pushed, _t, _tm = _controller()
    ctrl._capture_state = ctrl.STATE_RUNNING
    ctrl._ssl_logger = MagicMock()
    ctrl.request_discovery()
    modal, callback = pushed[-1]
    assert isinstance(modal, DiscoveryOfferModal)
    callback(False)
    assert ctrl._capture_state == ctrl.STATE_RUNNING
    callback(True)
    assert ctrl._capture_state == ctrl.STATE_STOPPING
    assert ctrl._restart_after_stop is not None
    ctrl._ssl_logger.request_stop.assert_called_once()


def test_wizard_restart_result_starts_spawn_profile_capture():
    from friTap.tui.discovery_guidance import DiscoveryWizardResult

    ctrl, state, _p, toasts, _t = _controller(spawn=False, keylog_path="k.log")
    applied, started = [], []
    ctrl._screen._apply_target = lambda *a, **k: applied.append((a, k))
    ctrl._screen._apply_mode = lambda *a: applied.append(a)
    ctrl._screen._start_capture = started.append
    snap = snapshot_from_state(state, capture_mode="keys")
    ctrl._capture_state = ctrl.STATE_STOPPED
    ctrl._on_discovery_wizard_result(
        snap, DiscoveryWizardResult(action="restart", profile_path="/p.json"))
    assert started == [state]
    assert state.spawn is True and state.profile_path == "/p.json" and state.target == PKG
    assert ("keys", "Keys Only", mode_config(snap)) in applied
    assert any(texts.SPAWN_SWITCH_NOTICE == msg for msg, _kw in toasts)


def test_wizard_restart_waits_for_running_teardown():
    from friTap.tui.discovery_guidance import DiscoveryWizardResult

    ctrl, state, *_ = _controller()
    ctrl._screen._start_capture = MagicMock()
    ctrl._capture_state = ctrl.STATE_STOPPING
    ctrl._on_discovery_wizard_result(
        snapshot_from_state(state), DiscoveryWizardResult(action="restart", profile_path="/p"))
    ctrl._screen._start_capture.assert_not_called()
    assert ctrl._restart_after_stop is not None


def test_wizard_save_and_cancel_results_do_not_start():
    from friTap.tui.discovery_guidance import DiscoveryWizardResult

    ctrl, state, _p, toasts, _t = _controller()
    ctrl._screen._start_capture = MagicMock()
    ctrl._on_discovery_wizard_result(snapshot_from_state(state), None)
    ctrl._on_discovery_wizard_result(snapshot_from_state(state), DiscoveryWizardResult())
    ctrl._on_discovery_wizard_result(
        snapshot_from_state(state), DiscoveryWizardResult(action="save", profile_path="/p"))
    ctrl._screen._start_capture.assert_not_called()
    assert any("/p" in msg for msg, _kw in toasts)


def test_embedded_logger_disables_cli_live_hints():
    ctrl, *_ = _controller()
    logger = types.SimpleNamespace(live_hints_enabled=True)
    ctrl._ssl_logger = logger
    ctrl._embed_session_logger(logger)
    assert logger.live_hints_enabled is False
