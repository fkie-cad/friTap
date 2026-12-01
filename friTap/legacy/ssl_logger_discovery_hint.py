"""The "no TLS keys -> try process discovery" hint for :class:`SSL_Logger`.

Android apps such as Gemini hand their TLS to another app's process, so a
capture of the app alone yields no keys (or a crash-like early exit). This
mixin tracks whether a transport key arrived, prints a live one-liner after
:data:`~friTap.discovery_hints.LIVE_HINT_DELAY_SECONDS` without one (CLI only),
and at teardown prints the full ``[Hint]`` and emits a :class:`~friTap.events.HintEvent`.

No Frida call runs at teardown: Android-ness comes from the
``_is_android_target()`` cache warmed at startup (unset -> not Android).
The host class owns the state; the wording lives in :mod:`friTap.discovery_hints`.
"""

import threading
import time

from ..discovery_hints import (
    EARLY_EXIT_POINTER,
    LIVE_HINT_DELAY_SECONDS,
    build_hint,
    format_hint_lines,
    hint_code,
    is_transport_secret,
    live_hint_message,
    should_offer_discovery,
)
from ..events import HintEvent


class DiscoveryHintMixin:
    """Transport-key tracking, the live hint timer and the exit-time discovery hint."""

    # Class-level defaults so ``__new__`` test instances work.
    _captured_transport_secret = False
    _capture_started_at = None
    _live_hint_timer = None
    _discovery_hint_emitted = False
    _discovery_pointer_logged = False
    #: Embedding hosts (the TUI) set this False to suppress the live CLI one-liner.
    live_hints_enabled = True
    #: Injectable for tests: ``factory(seconds, callback) -> timer`` with start()/cancel().
    _live_hint_timer_factory = staticmethod(threading.Timer)

    def _note_transport_key(self, event) -> None:
        """Record a captured transport key (memory-scan findings do not count) and stop the live hint."""
        if not is_transport_secret(getattr(event, "protocol", None)):
            return
        self._captured_transport_secret = True
        self._cancel_live_discovery_hint()

    # --- startup -------------------------------------------------------------

    def _prewarm_android_target_cache(self) -> None:
        """Fill the ``_is_android_target()`` cache now (mobile only) so teardown needs no Frida call.

        Never raises: a failed query only means no discovery hint.
        """
        if not getattr(self, "mobile", False):
            return
        try:
            self._is_android_target()
        except Exception:  # noqa: BLE001 - must never fail startup
            self.logger.debug("Android target pre-check failed", exc_info=True)

    def _on_capture_started(self) -> None:
        """Note the start time and arm the live hint; never raises."""
        self._capture_started_at = time.monotonic()
        try:
            self._start_live_discovery_hint_timer()
        except Exception:  # noqa: BLE001 - a hint must never break the capture
            self.logger.debug("live discovery hint timer failed", exc_info=True)

    # --- conditions ----------------------------------------------------------

    def _android_target_known(self) -> bool:
        """The cached Android verdict; False when it was never computed (no Frida call)."""
        return getattr(self, "_android_target_cached", None) is True

    def _profile_capture_requested(self) -> bool:
        device = getattr(getattr(self, "_config", None), "device", None)
        requested = bool(getattr(device, "profile_capture_requested", False))
        return requested or bool(getattr(self, "_profile_capture_active", False))

    def _discovery_hint_applies(self) -> bool:
        """Whether this capture should suggest process discovery (see should_offer_discovery).

        Never after friTap failed to instrument the target itself: the missing keys
        are then friTap's failure, and discovery would be the wrong advice.
        """
        if getattr(self, "_instrumentation_failed", False):
            return False
        return should_offer_discovery(
            is_android=self._android_target_known(),
            mobile=getattr(self, "mobile", False),
            captured_transport_secret=self._captured_transport_secret,
            profile_requested=self._profile_capture_requested(),
            pid_known=bool(getattr(self, "pid", None)),
        )

    def _json_stdout_stream_active(self) -> bool:
        output = getattr(getattr(self, "_config", None), "output", None)
        return bool(getattr(output, "json_stream", False))

    def _live_hint_allowed(self) -> bool:
        """CLI only: not under ``-j -``, not in the TUI, and the host did not switch it off."""
        return (self.live_hints_enabled and not getattr(self, "_tui_mode", False)
                and not self._json_stdout_stream_active())

    # --- live hint -----------------------------------------------------------

    def _start_live_discovery_hint_timer(self) -> None:
        """Arm the one-shot live hint when it could apply (Android -m, no profile)."""
        if self._live_hint_timer is not None or not self._live_hint_allowed():
            return
        if not self._discovery_hint_applies():
            return
        timer = self._live_hint_timer_factory(LIVE_HINT_DELAY_SECONDS, self._fire_live_discovery_hint)
        timer.daemon = True
        self._live_hint_timer = timer
        timer.start()

    def _fire_live_discovery_hint(self) -> None:
        """Timer callback: print the one-liner if still no transport key arrived."""
        if self._captured_transport_secret or not getattr(self, "running", True):
            return
        self.special_logger.info(
            "[Hint] " + live_hint_message(getattr(self, "target_app", None), LIVE_HINT_DELAY_SECONDS))

    def _cancel_live_discovery_hint(self) -> None:
        timer, self._live_hint_timer = self._live_hint_timer, None
        if timer is not None:
            try:
                timer.cancel()
            except Exception:  # noqa: BLE001
                pass

    # --- exit hint -----------------------------------------------------------

    def _seconds_since_capture_start(self):
        started = self._capture_started_at
        return None if started is None else time.monotonic() - started

    def _build_discovery_hint(self):
        from .profile_capture import adb_serial_of
        code = hint_code(death_before_capture=bool(getattr(self, "_death_before_capture", False)),
                         seconds_since_start=self._seconds_since_capture_start())
        return build_hint(code, getattr(self, "target_app", None), adb_serial_of(self))

    def _emit_discovery_hint(self) -> None:
        """Print the discovery ``[Hint]`` and emit a HintEvent, once, when it applies. Never raises."""
        self._cancel_live_discovery_hint()
        if self._discovery_hint_emitted or not self._discovery_hint_applies():
            return
        self._discovery_hint_emitted = True
        try:
            hint = self._build_discovery_hint()
            self.special_logger.info("\n" + "\n".join(format_hint_lines(hint)))
            self._event_bus.emit(HintEvent(
                code=hint.code, message=hint.message, suggestions=list(hint.suggestions)))
        except Exception:  # noqa: BLE001 - never break teardown
            self.logger.debug("discovery hint failed", exc_info=True)

    def _log_early_exit_discovery_pointer(self) -> None:
        """Add the "see the [Hint] below" line to an early-exit report, once, when the hint will follow."""
        if self._discovery_pointer_logged or not self._discovery_hint_applies():
            return
        self._discovery_pointer_logged = True
        self.logger.warning(EARLY_EXIT_POINTER)
