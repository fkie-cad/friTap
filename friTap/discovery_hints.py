"""The "no TLS keys -> try process discovery" hint (pure; all wording lives here).

Android apps often hand their TLS to another process: Gemini
(``com.google.android.apps.bard``) lets the Google app make its requests. A
capture of such an app ends with 0 keys or with a crash-like "target went
away" headline. This module decides whether to suggest process discovery and
builds the suggestion; the logger prints it (``[Hint]`` lines), emits it as a
``hint`` event and the agent API surfaces it as ``hints``.

Nothing here does I/O. The package name and serial come from the command line
and are escaped (:func:`friTap.text_safety.visible_controls`) and shell-quoted
before they appear in a suggested command.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import List, Optional

from .text_safety import visible_controls

#: KeylogEvent protocols that do not prove the target's own transport keys were
#: captured: heap memory-scan findings and protocol-agnostic scan candidates.
TRANSPORT_EXCLUDED_PROTOCOLS = ("memscan", "scan_candidate")

#: A target that died (or the session that ended) this soon after the capture
#: started "exited early": it probably handed its work to another process.
EARLY_EXIT_SECONDS = 15

#: Seconds without a transport key before the live (in-capture) hint fires.
LIVE_HINT_DELAY_SECONDS = 30.0

#: Seconds suggested for ``--discover`` / ``tlslibhunter discover --duration``.
SUGGESTED_DISCOVER_SECONDS = 30
#: Seconds suggested for ``tlslibhunter discover --baseline``.
SUGGESTED_BASELINE_SECONDS = 5

HINT_NO_KEYS = "no_keys"
HINT_TARGET_EXITED_EARLY = "target_exited_early"
#: Frida timed out spawning the app: Android started another app's process instead
#: (Gemini's launcher activity hands off to the Google app before its own process runs).
HINT_SPAWN_TIMEOUT = "spawn_timeout"
DISCOVERY_HINT_CODES = (HINT_NO_KEYS, HINT_TARGET_EXITED_EARLY, HINT_SPAWN_TIMEOUT)

#: Text of Frida's spawn timeout (``frida.TimedOutError``) for an app that never launched.
SPAWN_TIMEOUT_TEXT = "waiting for app to launch"

SERIAL_PLACEHOLDER = "<SERIAL>"
DELEGATE_PLACEHOLDER = "<other.package>"

#: The line added to the early-exit crash report when the hint will follow.
EARLY_EXIT_POINTER = (
    "  -> This app may hand its traffic to another process; see the [Hint] below.")


@dataclass
class DiscoveryHint:
    """A suggestion to re-run with process discovery: ``code``, prose and commands."""

    code: str
    message: str
    suggestions: List[str] = field(default_factory=list)


def is_transport_secret(protocol: Optional[str]) -> bool:
    """True when a KeylogEvent of *protocol* carries the target's own transport keys."""
    return (protocol or "") not in TRANSPORT_EXCLUDED_PROTOCOLS


def should_offer_discovery(*, is_android: bool, mobile, captured_transport_secret: bool,
                           profile_requested: bool, pid_known: bool) -> bool:
    """Whether a capture that just ended should suggest process discovery.

    Only Android mobile captures (``-m``) of a known process that produced no
    transport key and did not already use ``--profile``/``--discover``/``--also-package``.
    """
    return bool(is_android and mobile and pid_known
                and not captured_transport_secret and not profile_requested)


def hint_code(*, death_before_capture: bool, seconds_since_start: Optional[float]) -> str:
    """``target_exited_early`` for a target lost before or soon after the start, else ``no_keys``."""
    if death_before_capture:
        return HINT_TARGET_EXITED_EARLY
    if seconds_since_start is not None and seconds_since_start < EARLY_EXIT_SECONDS:
        return HINT_TARGET_EXITED_EARLY
    return HINT_NO_KEYS


def _display_name(value: Optional[str]) -> str:
    """*value* with control characters made visible (for prose)."""
    return visible_controls(value or "")


def _shell_word(text: str, placeholder: str) -> str:
    """Already-escaped *text* shell-quoted for a suggested command; *placeholder* when empty."""
    return shlex.quote(text) if text else placeholder


def _messages(package: str) -> dict:
    return {
        HINT_NO_KEYS: (
            f"No TLS keys were captured from {package}. On Android the TLS often runs "
            "in another process (e.g. Gemini hands off to the Google app). Process "
            "discovery finds those processes and captures them from their start:"),
        HINT_TARGET_EXITED_EARLY: (
            f"{package} exited right after start and no TLS keys were captured. It "
            "probably handed its work to another app's process. Process discovery "
            "finds those processes and captures them from their start:"),
        HINT_SPAWN_TIMEOUT: (
            f"{package} did not start its own process in time. Launcher apps such as "
            "Gemini hand off to another app's process (the Google app) instead. Process "
            "discovery finds those processes, and a profile capture spawn-gates them:"),
    }


def _profile_arg(package_name: str) -> str:
    """The suggested profile file ``<pkg>.profile.json``, shell-quoted as one word."""
    if not package_name:
        return "<package>.profile.json"
    return shlex.quote(f"{package_name}.profile.json")


def _suggestions(package_name: str, serial: str) -> List[str]:
    """The suggested commands; *package_name* is escaped, *serial* already a shell word."""
    package = _shell_word(package_name, "<package>")
    profile = _profile_arg(package_name)
    return [
        (f"fritap -m {serial} --discover {SUGGESTED_DISCOVER_SECONDS} "
         f"--discover-baseline {SUGGESTED_BASELINE_SECONDS} -k keys.log -s {package}"),
        (f"tlslibhunter discover {package} --serial {serial} "
         f"--baseline {SUGGESTED_BASELINE_SECONDS} --duration {SUGGESTED_DISCOVER_SECONDS} "
         f"--write-profile {profile}"),
        f"fritap -m {serial} --profile {profile} -k keys.log -s {package}",
        (f"fritap -m {serial} --also-package {DELEGATE_PLACEHOLDER} -k keys.log -s {package}"
         "  (if you already know the process that does the work)"),
    ]


def build_hint(code: str, target_package: Optional[str],
               serial: Optional[str]) -> DiscoveryHint:
    """The hint for *code* (``no_keys`` / ``target_exited_early``) and the given target."""
    if code not in DISCOVERY_HINT_CODES:
        code = HINT_NO_KEYS
    package_name = _display_name(target_package)
    serial_name = _display_name(serial if isinstance(serial, str) else None)
    message = _messages(package_name or "the target")[code]
    return DiscoveryHint(code=code, message=message, suggestions=_suggestions(
        package_name, _shell_word(serial_name, SERIAL_PLACEHOLDER)))


def live_hint_message(target_package: Optional[str], seconds: float) -> str:
    """The one-line in-capture hint shown when no transport key arrived after *seconds*."""
    package = _display_name(target_package) or "the target"
    return (f"No TLS keys yet from {package} after {seconds:.0f} s. If the app hands off "
            f"to another process, stop (Ctrl+C) and re-run with --discover "
            f"{SUGGESTED_DISCOVER_SECONDS} (details at exit).")


def is_spawn_timeout_offer(*, mobile, spawn: bool, profile_requested: bool, error_text: str) -> bool:
    """Whether a spawn timeout on an Android device should suggest process discovery."""
    return bool(mobile and spawn and not profile_requested
                and SPAWN_TIMEOUT_TEXT in (error_text or ""))


def format_hint_lines(hint: DiscoveryHint) -> List[str]:
    """CLI lines: ``[Hint] <message>`` then one ``  -> <command>`` per suggestion."""
    return [f"[Hint] {hint.message}", *(f"  -> {command}" for command in hint.suggestions)]


__all__ = [
    "TRANSPORT_EXCLUDED_PROTOCOLS", "EARLY_EXIT_SECONDS", "LIVE_HINT_DELAY_SECONDS",
    "HINT_NO_KEYS", "HINT_TARGET_EXITED_EARLY", "HINT_SPAWN_TIMEOUT", "DISCOVERY_HINT_CODES",
    "SPAWN_TIMEOUT_TEXT", "is_spawn_timeout_offer",
    "SERIAL_PLACEHOLDER", "EARLY_EXIT_POINTER", "DiscoveryHint", "is_transport_secret",
    "should_offer_discovery", "hint_code", "build_hint", "live_hint_message",
    "format_hint_lines",
]
