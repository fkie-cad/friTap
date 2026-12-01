"""Textual pilot tests: DiscoveryWizardModal, DiscoveryOfferModal and the ``D`` binding.

``discover_profile_document`` is mocked; nothing touches a device.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import pytest

pytest.importorskip("textual")

from friTap.android_discovery import (  # noqa: E402
    DiscoveryFailedError,
    DiscoveryUnavailableError,
)
from friTap.tui.app import FriTapApp  # noqa: E402
from friTap.tui.discovery_guidance import DiscoverySnapshot  # noqa: E402
from friTap.tui.modals.discovery_offer_modal import DiscoveryOfferModal  # noqa: E402
from friTap.tui.modals.discovery_wizard_modal import (  # noqa: E402
    DiscoveryWizardModal,
    visible_widgets,
)

from .test_tui_discovery_guidance import DELEGATE, PKG, sample_document  # noqa: E402

DISCOVER = "friTap.android_discovery.discover_profile_document"


def _snapshot(tmp_path) -> DiscoverySnapshot:
    return DiscoverySnapshot(target=PKG, spawn=True, device_id="SERIAL1",
                             device_platform="android", device_type="usb",
                             capture_mode="keys", keylog_path=str(tmp_path / "keys.log"),
                             target_package=PKG)


def _run(body, size=(110, 45)):
    async def _main() -> None:
        with patch("friTap.tui.screens.main_screen.MainScreen._start_wizard"):
            app = FriTapApp()
            async with app.run_test(size=size) as pilot:
                await pilot.pause()
                await body(app, pilot)

    asyncio.run(_main())


async def _wait_for(pilot, predicate, rounds=100):
    for _ in range(rounds):
        if predicate():
            return
        await pilot.pause(0.02)
    raise AssertionError("condition not reached")


async def _push_wizard(app, pilot, tmp_path, result):
    modal = DiscoveryWizardModal(_snapshot(tmp_path))
    await app.push_screen(modal, callback=lambda r: result.setdefault("r", r))
    await pilot.pause()
    return modal


def test_visible_widgets_per_phase():
    assert "#btn-start" in visible_widgets("explain")
    assert "#candidate-list" in visible_widgets("results")
    assert "#btn-restart" not in visible_widgets("empty")
    assert visible_widgets("error") == {"#btn-close"}


def test_wizard_explain_start_results_restart(tmp_path):
    result, calls = {}, {}

    def fake_discover(serial, package, duration, *, baseline, on_phase, sleep):
        calls.update(serial=serial, package=package, duration=duration, baseline=baseline)
        on_phase("baseline")
        on_phase("interact")
        return sample_document()

    async def body(app, pilot):
        modal = await _push_wizard(app, pilot, tmp_path, result)
        assert modal.phase == "explain"
        assert "root" in str(modal.query_one("#wizard-text").render())
        await pilot.click("#duration-60")
        await pilot.click("#btn-start")
        await _wait_for(pilot, lambda: modal.phase == "results")
        assert modal.selected_processes() == [DELEGATE, "com.google.android.gms:persistent"]
        modal.query_one("#candidate-list").deselect("com.google.android.gms:persistent")
        await pilot.pause()
        await pilot.click("#btn-restart")
        await pilot.pause()

    with patch(DISCOVER, side_effect=fake_discover):
        _run(body)
    assert calls == {"serial": "SERIAL1", "package": PKG, "duration": 60, "baseline": 5}
    res = result["r"]
    assert res.action == "restart"
    assert res.profile_path == str(tmp_path / f"{PKG}.profile.json")
    saved = json.loads((tmp_path / f"{PKG}.profile.json").read_text())
    assert [c["process"] for c in saved["candidates"]] == [PKG, DELEGATE, "system_server"]
    assert saved == res.document


def test_wizard_save_only(tmp_path):
    result = {}

    async def body(app, pilot):
        modal = await _push_wizard(app, pilot, tmp_path, result)
        await pilot.click("#btn-start")
        await _wait_for(pilot, lambda: modal.phase == "results")
        modal.query_one("#save-path").value = str(tmp_path / "out" / "p.json")
        await pilot.click("#btn-save")
        await pilot.pause()

    with patch(DISCOVER, return_value=sample_document()):
        _run(body)
    assert result["r"].action == "save"
    assert (tmp_path / "out" / "p.json").is_file()


def test_wizard_empty_result_offers_close_only(tmp_path):
    doc = sample_document()
    doc["candidates"] = doc["candidates"][:1]
    result = {}

    async def body(app, pilot):
        modal = await _push_wizard(app, pilot, tmp_path, result)
        await pilot.click("#btn-start")
        await _wait_for(pilot, lambda: modal.phase == "empty")
        assert "library-scan" in str(modal.query_one("#wizard-text").render())
        assert not modal.query_one("#btn-restart").display
        await pilot.click("#btn-close")
        await pilot.pause()

    with patch(DISCOVER, return_value=doc):
        _run(body)
    assert result["r"].action is None


@pytest.mark.parametrize("error, expected", [
    (DiscoveryUnavailableError("no tlslibhunter"), "tlsLibHunter>=0.4.2"),
    (DiscoveryFailedError("su: [red]not found\x1b"), "rooted"),
    (OSError("adb gone"), "adb gone"),
])
def test_wizard_error_page(tmp_path, error, expected):
    result = {}

    async def body(app, pilot):
        modal = await _push_wizard(app, pilot, tmp_path, result)
        await pilot.click("#btn-start")
        await _wait_for(pilot, lambda: modal.phase == "error")
        text = str(modal.query_one("#wizard-text").render())
        assert expected in text and "\x1b" not in text
        await pilot.click("#btn-close")
        await pilot.pause()

    with patch(DISCOVER, side_effect=error):
        _run(body)
    assert result["r"].action is None


def test_wizard_cancel_during_interact(tmp_path):
    result, outcome = {}, {}

    def fake_discover(serial, package, duration, *, baseline, on_phase, sleep):
        on_phase("interact")
        try:
            sleep(30)
        except Exception as exc:  # the engine sees the cancellation
            outcome["raised"] = type(exc).__name__
            raise
        return sample_document()

    async def body(app, pilot):
        modal = await _push_wizard(app, pilot, tmp_path, result)
        await pilot.click("#btn-start")
        await _wait_for(pilot, lambda: modal.phase == "interact")
        assert "Use" in str(modal.query_one("#wizard-text").render())
        await pilot.click("#btn-cancel")
        await _wait_for(pilot, lambda: "raised" in outcome)
        await pilot.pause()
        assert not isinstance(app.screen, DiscoveryWizardModal)

    with patch(DISCOVER, side_effect=fake_discover):
        _run(body)
    assert result["r"].action is None
    assert outcome["raised"] == "DiscoveryCancelled"


@pytest.mark.parametrize("button, expected", [("#btn-yes", True), ("#btn-no", False)])
def test_offer_modal(button, expected):
    result = {}

    async def body(app, pilot):
        modal = DiscoveryOfferModal.end_of_capture(PKG)
        await app.push_screen(modal, callback=lambda r: result.setdefault("r", r))
        await pilot.pause()
        assert "Gemini" in str(modal.query_one("#offer-body").render())
        await pilot.click(button)
        await pilot.pause()

    _run(body)
    assert result["r"] is expected


def _set_android_target(app, package=PKG):
    state = app.app_state
    state.device_platform, state.device_type = "android", "usb"
    state.target, state.target_package, state.device_id = package, package, "SERIAL1"


def test_d_binding_opens_wizard_when_available():
    async def body(app, pilot):
        _set_android_target(app)
        screen = app.screen
        assert screen.check_action("find_tls_processes", ()) is True
        await pilot.press("D")
        await pilot.pause()
        assert isinstance(app.screen, DiscoveryWizardModal)

    _run(body)


def test_d_binding_hidden_but_explains_when_unavailable():
    async def body(app, pilot):
        screen = app.screen
        assert screen.check_action("find_tls_processes", ()) is False
        await pilot.press("D")
        await pilot.pause()
        assert not isinstance(app.screen, DiscoveryWizardModal)
        messages = [n.message for n in app._notifications]
        assert any("Android device" in m for m in messages)

    _run(body)


def test_help_lists_d():
    from friTap.tui.modals.help_modal import _build_help_text
    assert "Find the processes" in _build_help_text()
