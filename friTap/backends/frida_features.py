#!/usr/bin/env python3

"""Named capability flags for the installed or remote Frida version.

friTap supports old Frida 17.x releases while using better behaviour on newer
ones. Every new-vs-old branch asks a flag here instead of comparing versions
inline. An unknown or unparseable version yields all flags False, i.e. the
conservative old behaviour.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from typing import Any, Optional

import frida

Version = tuple[int, int, int]

# Anchored at the start: "17.28.1-dev" parses, "foo 17.28.1" does not.
_VERSION_RE = re.compile(r"^\s*(\d+)\.(\d+)\.(\d+)")

# Python Session wrapper exposes ``.pid``; older wrappers do not proxy it.
SESSION_PID_MIN: Version = (17, 16, 0)
# Memory.scan accepts a match pattern that starts with a wildcard byte; Frida
# <= 17.15 rejects it (agent/shared/arm64_xref.ts withoutLeadingWildcards).
LEADING_WILDCARD_PATTERNS_MIN: Version = (17, 16, 0)
# frida-server no longer drops > 128 KiB WebSocket messages (frida-core#1267;
# see friTap.backends.frida_remote_limits).
SERVER_LARGE_MESSAGES_MIN: Version = (17, 25, 0)
# Interceptor hooks installed during attach are live before the first handshake.
HOOKS_LIVE_ON_ATTACH_MIN: Version = (17, 28, 0)
# Observers (e.g. module/thread observers) can replay existing state safely.
OBSERVER_REPLAY_SAFE_MIN: Version = (17, 28, 0)


def parse_frida_version(text: Any) -> Optional[Version]:
    """``(major, minor, patch)`` of a leading ``X.Y.Z`` in *text*, else None."""
    if not isinstance(text, str):
        return None
    match = _VERSION_RE.match(text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _at_least(version: Optional[Version], minimum: Version) -> bool:
    """True when *version* is known and not older than *minimum*."""
    return version is not None and version >= minimum


@dataclass(frozen=True)
class FridaFeatures:
    """Capability flags of one Frida version (all False when unknown)."""

    version: Optional[Version]
    session_pid: bool
    leading_wildcard_patterns: bool
    server_large_messages: bool
    hooks_live_on_attach: bool
    observer_replay_safe: bool

    @classmethod
    def from_version(cls, version: Optional[Version]) -> "FridaFeatures":
        """Derive every flag from a parsed *version* (None = unknown)."""
        return cls(
            version=version,
            session_pid=_at_least(version, SESSION_PID_MIN),
            leading_wildcard_patterns=_at_least(version, LEADING_WILDCARD_PATTERNS_MIN),
            server_large_messages=_at_least(version, SERVER_LARGE_MESSAGES_MIN),
            hooks_live_on_attach=_at_least(version, HOOKS_LIVE_ON_ATTACH_MIN),
            observer_replay_safe=_at_least(version, OBSERVER_REPLAY_SAFE_MIN),
        )


def features_from_version(text: Any) -> FridaFeatures:
    """Flags for a version string, e.g. a remote frida-server's version."""
    return FridaFeatures.from_version(parse_frida_version(text))


@functools.lru_cache(maxsize=1)
def local_features() -> FridaFeatures:
    """Flags for the locally installed ``frida`` package (cached)."""
    return features_from_version(getattr(frida, "__version__", None))
