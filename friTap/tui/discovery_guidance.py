"""Pure helpers behind the TUI's Android process-discovery guidance.

No Textual here: the gate, the session snapshot, the live-hint decision, the
candidate rows of a discovered profile, the default profile path and the
cancellable sleep handed to the discovery engine. The widgets and the capture
controller call these, and the unit tests exercise them directly.
"""

from __future__ import annotations

import os
import re
import threading
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from friTap.android_discovery import (
    ROLE_SHARED_SYSTEM,
    filter_profile_document,
    is_valid_android_package,
)

from . import discovery_texts as texts

ANDROID_PLATFORM = "android"
USB_DEVICE_TYPE = "usb"
DURATION_CHOICES = (15, 30, 60)
DEFAULT_DURATION = 30
BASELINE_SECONDS = 5
PROFILE_SUFFIX = ".profile.json"
_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_MAX_DETAIL_CHARS = 60


@dataclass
class DiscoverySnapshot:
    """The capture setup discovery needs, read before the AppState is cleared."""

    target: str = ""
    spawn: bool = False
    device_id: str = ""
    device_platform: str = ""
    device_type: str = ""
    capture_mode: str = ""
    pcap_path: str = ""
    keylog_path: str = ""
    live: bool = False
    live_mode: str = ""
    full_capture: bool = False
    owner_capture: bool = False
    target_package: str = ""
    profile_active: bool = False
    tls_key_count: int = 0


@dataclass
class DiscoveryWizardResult:
    """What the wizard ended with: ``action`` is "restart", "save" or None."""

    action: Optional[str] = None
    profile_path: str = ""
    document: dict = field(default_factory=dict)


class DiscoveryCancelled(Exception):
    """Raised by the cancellable sleep once the user cancelled discovery."""


def profile_active(state) -> bool:
    """True when *state* already asks for a multi-process (profile) capture."""
    return bool(getattr(state, "profile_path", "") or getattr(state, "also_packages", None))


def discovery_available(state, *, profile_active: bool) -> bool:
    """Discovery fits: Android over USB, a valid package, no profile capture yet."""
    return discovery_unavailable_reason(state, profile_active=profile_active) is None


def discovery_unavailable_reason(state, *, profile_active: bool) -> Optional[str]:
    """Why discovery does not fit *state* (user-facing text), or None when it does."""
    if (getattr(state, "device_platform", "") != ANDROID_PLATFORM
            or getattr(state, "device_type", "") != USB_DEVICE_TYPE):
        return texts.UNAVAILABLE_NOT_ANDROID
    if not is_valid_android_package(getattr(state, "target_package", "")):
        return texts.UNAVAILABLE_NO_PACKAGE
    if profile_active:
        return texts.UNAVAILABLE_PROFILE_ACTIVE
    return None


def snapshot_from_state(state, *, capture_mode: str = "", tls_key_count: int = 0
                        ) -> DiscoverySnapshot:
    """A :class:`DiscoverySnapshot` of *state* (any AppState-like object)."""
    def get(name, default=""):
        return getattr(state, name, default)
    return DiscoverySnapshot(
        target=get("target"), spawn=bool(get("spawn", False)),
        device_id=get("device_id"), device_platform=get("device_platform"),
        device_type=get("device_type"), capture_mode=capture_mode or "",
        pcap_path=get("pcap_path"), keylog_path=get("keylog_path"),
        live=bool(get("live", False)), live_mode=get("live_mode"),
        full_capture=bool(get("full_capture", False)),
        owner_capture=bool(get("owner_capture", False)),
        target_package=get("target_package"), profile_active=profile_active(state),
        tls_key_count=int(tls_key_count or 0))


def should_show_live_hint(*, generation_matches: bool, running: bool, tls_key_count: int
                          ) -> bool:
    """The live toast fires only for the same, still running session without keys."""
    return generation_matches and running and tls_key_count == 0


def should_offer_at_end(snapshot: DiscoverySnapshot, *, restart_pending: bool) -> bool:
    """Offer discovery after a capture that ended without TLS keys."""
    return (not restart_pending and snapshot.tls_key_count == 0
            and discovery_available(snapshot, profile_active=snapshot.profile_active))


def selected_identifier(identifier: str, name: str) -> str:
    """The Android package of a picked process: its app identifier, else a package-shaped name."""
    if identifier:
        return identifier
    return name if is_valid_android_package(name) else ""


def spawn_target_package(target: str) -> str:
    """The package of a spawn target, or "" when it is a command, not a package."""
    return target if is_valid_android_package(target) else ""


# -- Profile documents ----------------------------------------------------------


@dataclass(frozen=True)
class CandidateRow:
    """One displayed candidate (raw device strings; escape when rendering)."""

    pid: int
    process: str
    role: str
    detail: str


def _candidate_detail(cand: dict) -> str:
    if cand.get("confirmed") is True:
        return "confirmed"
    evidence = cand.get("evidence")
    if isinstance(evidence, (list, tuple)) and evidence:
        text = str(evidence[0])
        return text if len(text) <= _MAX_DETAIL_CHARS else text[:_MAX_DETAIL_CHARS] + "..."
    return ""


def _row(cand: dict) -> CandidateRow:
    return CandidateRow(pid=int(cand.get("pid", 0)), process=str(cand.get("process", "")),
                        role=str(cand.get("role", "")), detail=_candidate_detail(cand))


def selectable_rows(document: dict) -> list:
    """Attributable candidates other than the target's main process (the user picks these)."""
    target = document.get("target_package")
    return [_row(cand) for cand in document.get("candidates") or ()
            if cand.get("role") != ROLE_SHARED_SYSTEM and cand.get("process") != target]


def shared_rows(document: dict) -> list:
    """Shared system candidates: reported only, never hooked."""
    return [_row(cand) for cand in document.get("candidates") or ()
            if cand.get("role") == ROLE_SHARED_SYSTEM]


def filtered_document(document: dict, selected_processes: Iterable[str]) -> dict:
    """The profile to save: the target plus the processes the user kept."""
    return filter_profile_document(document, list(selected_processes))


def default_profile_path(package: str, keylog_path: str = "", cwd: Optional[str] = None
                         ) -> str:
    """``<keylog dir or cwd>/<package>.profile.json`` with a filesystem-safe name."""
    directory = os.path.dirname(keylog_path) if keylog_path else ""
    directory = directory or cwd or os.getcwd()
    name = _UNSAFE_FILENAME_CHARS.sub("_", package or "") or "discovery"
    return os.path.join(directory, name.lstrip(".") + PROFILE_SUFFIX)


def make_cancellable_sleep(cancel: threading.Event) -> Callable[[float], None]:
    """A ``sleep`` for the engine that returns early and raises once *cancel* is set."""
    def _sleep(seconds: float) -> None:
        if cancel.wait(max(0.0, float(seconds))):
            raise DiscoveryCancelled()
    return _sleep


# -- Restarting with a profile --------------------------------------------------


def apply_snapshot_for_profile_restart(state, snapshot: DiscoverySnapshot,
                                       profile_path: str) -> None:
    """Restore *snapshot* into *state* as a spawn-mode profile capture of its package."""
    package = snapshot.target_package
    state.target = package
    state.target_display = package
    state.spawn = True
    state.target_package = package
    state.profile_path = profile_path
    state.also_packages = []
    for name in ("device_id", "device_platform", "device_type"):
        if getattr(snapshot, name):
            setattr(state, name, getattr(snapshot, name))


def mode_config(snapshot: DiscoverySnapshot) -> dict:
    """The ``_apply_mode`` config dict that restores the snapshot's capture mode."""
    return {"keylog": snapshot.keylog_path, "pcap": snapshot.pcap_path,
            "live": snapshot.live, "live_mode": snapshot.live_mode,
            "full_capture": snapshot.full_capture, "owner_capture": snapshot.owner_capture}


def mode_display(mode_id: str) -> str:
    """The status-bar name of a capture mode id ("Custom" when unknown)."""
    from .mode_controller import CAPTURE_MODES
    for mode in CAPTURE_MODES.values():
        if mode.mode_id == mode_id:
            return mode.apply_display
    return "Custom"
