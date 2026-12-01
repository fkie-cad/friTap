"""Spawn timeout on Android -> process-discovery hint (cli_errors._spawn_timeout_hints).

Verified on a Pixel 5: ``fritap -m <S> -s com.google.android.apps.bard`` fails with
Frida's "unexpectedly timed out while waiting for app to launch" (Gemini's launcher
hands off to the Google app), while a --profile capture of the same app works.
"""

from types import SimpleNamespace

from friTap.cli_errors import _spawn_timeout_hints
from friTap.discovery_hints import (
    HINT_SPAWN_TIMEOUT,
    build_hint,
    is_spawn_timeout_offer,
)

FRIDA_TEXT = "unexpectedly timed out while waiting for app to launch"
GEMINI = "com.google.android.apps.bard"


def _parsed(**overrides):
    base = dict(mobile="09011FDD4007DJ", spawn=True, exec=GEMINI, profile=None,
                discover=None, also_package=None)
    base.update(overrides)
    return SimpleNamespace(**base)


def test_offer_truth_table():
    assert is_spawn_timeout_offer(mobile=True, spawn=True, profile_requested=False, error_text=FRIDA_TEXT)
    assert not is_spawn_timeout_offer(mobile=None, spawn=True, profile_requested=False, error_text=FRIDA_TEXT)
    assert not is_spawn_timeout_offer(mobile=True, spawn=False, profile_requested=False, error_text=FRIDA_TEXT)
    assert not is_spawn_timeout_offer(mobile=True, spawn=True, profile_requested=True, error_text=FRIDA_TEXT)
    assert not is_spawn_timeout_offer(mobile=True, spawn=True, profile_requested=False, error_text="other timeout")
    assert not is_spawn_timeout_offer(mobile=True, spawn=True, profile_requested=False, error_text="")


def test_hint_lines_name_the_package_and_serial():
    lines = _spawn_timeout_hints(FRIDA_TEXT, _parsed())
    assert lines[0].startswith("[Hint] com.google.android.apps.bard did not start its own process")
    assert any("--discover 30 --discover-baseline 5" in line and "-m 09011FDD4007DJ" in line for line in lines)
    assert any(line.startswith("  -> tlslibhunter discover " + GEMINI) for line in lines)


def test_no_hint_with_a_profile_or_without_spawn():
    assert _spawn_timeout_hints(FRIDA_TEXT, _parsed(profile="g.json")) == []
    assert _spawn_timeout_hints(FRIDA_TEXT, _parsed(discover=30.0)) == []
    assert _spawn_timeout_hints(FRIDA_TEXT, _parsed(also_package=["x.y"])) == []
    assert _spawn_timeout_hints(FRIDA_TEXT, _parsed(spawn=False)) == []
    assert _spawn_timeout_hints(FRIDA_TEXT, _parsed(mobile=None)) == []


def test_serial_placeholder_when_mobile_is_a_flag():
    lines = _spawn_timeout_hints(FRIDA_TEXT, _parsed(mobile=True))
    assert any("-m <SERIAL>" in line for line in lines)


def test_spawn_timeout_hint_code_is_known():
    assert build_hint(HINT_SPAWN_TIMEOUT, GEMINI, None).code == HINT_SPAWN_TIMEOUT
