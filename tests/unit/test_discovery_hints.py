"""Tests for friTap.discovery_hints (the pure "try process discovery" hint)."""

import itertools
import shlex

import pytest

from friTap.discovery_hints import (
    EARLY_EXIT_SECONDS,
    HINT_NO_KEYS,
    HINT_TARGET_EXITED_EARLY,
    SERIAL_PLACEHOLDER,
    TRANSPORT_EXCLUDED_PROTOCOLS,
    DiscoveryHint,
    build_hint,
    format_hint_lines,
    hint_code,
    is_transport_secret,
    live_hint_message,
    should_offer_discovery,
)

GEMINI = "com.google.android.apps.bard"


class TestIsTransportSecret:
    @pytest.mark.parametrize("protocol", ["tls", "ssh", "mtproto", "rc4", "ipsec", "", None])
    def test_real_protocols_count(self, protocol):
        assert is_transport_secret(protocol)

    @pytest.mark.parametrize("protocol", TRANSPORT_EXCLUDED_PROTOCOLS)
    def test_scan_findings_do_not_count(self, protocol):
        assert not is_transport_secret(protocol)

    def test_excluded_set(self):
        assert TRANSPORT_EXCLUDED_PROTOCOLS == ("memscan", "scan_candidate")


class TestShouldOfferDiscovery:
    _FLAGS = ("is_android", "mobile", "captured_transport_secret", "profile_requested", "pid_known")

    @pytest.mark.parametrize("values", list(itertools.product([False, True], repeat=5)))
    def test_truth_table(self, values):
        kwargs = dict(zip(self._FLAGS, values))
        expected = (kwargs["is_android"] and kwargs["mobile"] and kwargs["pid_known"]
                    and not kwargs["captured_transport_secret"]
                    and not kwargs["profile_requested"])
        assert should_offer_discovery(**kwargs) is expected

    def test_mobile_serial_string_counts_as_mobile(self):
        assert should_offer_discovery(is_android=True, mobile="emulator-5556",
                                      captured_transport_secret=False,
                                      profile_requested=False, pid_known=True)

    def test_keyword_only(self):
        with pytest.raises(TypeError):
            should_offer_discovery(True, True, False, False, True)  # noqa


class TestHintCode:
    def test_death_before_capture_is_early(self):
        assert hint_code(death_before_capture=True, seconds_since_start=None) == HINT_TARGET_EXITED_EARLY
        assert hint_code(death_before_capture=True, seconds_since_start=500.0) == HINT_TARGET_EXITED_EARLY

    def test_unknown_start_is_no_keys(self):
        assert hint_code(death_before_capture=False, seconds_since_start=None) == HINT_NO_KEYS

    @pytest.mark.parametrize("seconds,code", [
        (0.0, HINT_TARGET_EXITED_EARLY),
        (14.999, HINT_TARGET_EXITED_EARLY),
        (15.0, HINT_NO_KEYS),
        (15.001, HINT_NO_KEYS),
        (300.0, HINT_NO_KEYS),
    ])
    def test_fifteen_second_boundary(self, seconds, code):
        assert EARLY_EXIT_SECONDS == 15
        assert hint_code(death_before_capture=False, seconds_since_start=seconds) == code


class TestBuildHint:
    def test_no_keys_message_and_commands(self):
        hint = build_hint(HINT_NO_KEYS, GEMINI, "emulator-5556")
        assert isinstance(hint, DiscoveryHint)
        assert hint.code == HINT_NO_KEYS
        assert hint.message.startswith(f"No TLS keys were captured from {GEMINI}.")
        assert "Gemini hands off to the Google app" in hint.message
        assert hint.suggestions[0] == (
            f"fritap -m emulator-5556 --discover 30 --discover-baseline 5 -k keys.log -s {GEMINI}")
        assert hint.suggestions[1] == (
            f"tlslibhunter discover {GEMINI} --serial emulator-5556 --baseline 5 "
            f"--duration 30 --write-profile {GEMINI}.profile.json")
        assert hint.suggestions[2] == (
            f"fritap -m emulator-5556 --profile {GEMINI}.profile.json -k keys.log -s {GEMINI}")
        assert hint.suggestions[3].startswith(
            f"fritap -m emulator-5556 --also-package <other.package> -k keys.log -s {GEMINI}")

    def test_target_exited_early_message(self):
        hint = build_hint(HINT_TARGET_EXITED_EARLY, GEMINI, "emulator-5556")
        assert hint.code == HINT_TARGET_EXITED_EARLY
        assert hint.message.startswith(f"{GEMINI} exited right after start")
        assert "another app's process" in hint.message

    @pytest.mark.parametrize("serial", [None, True, ""])
    def test_serial_placeholder(self, serial):
        hint = build_hint(HINT_NO_KEYS, GEMINI, serial)
        assert all(f"-m {SERIAL_PLACEHOLDER} " in s or f"--serial {SERIAL_PLACEHOLDER} " in s
                   for s in hint.suggestions)

    def test_unknown_code_falls_back_to_no_keys(self):
        assert build_hint("bogus", GEMINI, None).code == HINT_NO_KEYS

    def test_control_chars_escaped_and_quoted(self):
        evil = "com.evil\x1b[31m;rm -rf ~"
        hint = build_hint(HINT_NO_KEYS, evil, "ser\nial")
        text = "\n".join([hint.message, *hint.suggestions])
        assert "\x1b" not in text and "\nial" not in text
        assert "\\x1b" in hint.message
        # The package stays one shell word: shlex round-trips it as a single argv item.
        argv = shlex.split(hint.suggestions[0])
        assert argv[-1] == "com.evil\\x1b[31m;rm -rf ~"
        assert argv[2] == "ser\\nial"

    def test_missing_package(self):
        hint = build_hint(HINT_NO_KEYS, None, None)
        assert "the target" in hint.message
        assert hint.suggestions[0].endswith("-s <package>")


class TestLiveAndFormat:
    def test_live_hint_message(self):
        assert live_hint_message(GEMINI, 30.0) == (
            f"No TLS keys yet from {GEMINI} after 30 s. If the app hands off to another "
            "process, stop (Ctrl+C) and re-run with --discover 30 (details at exit).")

    def test_live_hint_escapes(self):
        assert "\x1b" not in live_hint_message("a\x1bb", 30)

    def test_format_hint_lines(self):
        hint = DiscoveryHint(code="no_keys", message="msg", suggestions=["a", "b"])
        assert format_hint_lines(hint) == ["[Hint] msg", "  -> a", "  -> b"]
