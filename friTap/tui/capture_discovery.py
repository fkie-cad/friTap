"""Android process-discovery guidance for ``CaptureController`` (Textual thread).

Three entry points lead to the :class:`DiscoveryWizardModal`:

* a live toast 30 s into a capture without TLS keys ("Press D ..."),
* the ``D`` binding (stopping a running capture after a confirmation),
* an offer after a capture that ended with no TLS keys.

A wizard "restart" turns the last capture into a spawn-mode profile capture
of the same package. The decisions live in :mod:`friTap.tui.discovery_guidance`.
"""

from __future__ import annotations

from friTap.discovery_hints import LIVE_HINT_DELAY_SECONDS

from . import discovery_texts as texts
from .discovery_guidance import (
    DiscoverySnapshot,
    apply_snapshot_for_profile_restart,
    discovery_unavailable_reason,
    mode_config,
    mode_display,
    profile_active,
    should_offer_at_end,
    should_show_live_hint,
    snapshot_from_state,
)

LIVE_HINT_TOAST_SECONDS = 15


class DiscoveryGuidanceMixin:
    """Discovery toast, ``D`` action, end-of-capture offer and profile restart."""

    _live_hint_timer = None
    _last_discovery_snapshot: DiscoverySnapshot | None = None

    # -- Snapshots -------------------------------------------------------------

    def _tls_key_count(self) -> int:
        handler = getattr(self, "_tui_handler", None)
        return int(getattr(handler, "tls_key_count", 0) or 0) if handler else 0

    def _discovery_snapshot(self, state) -> DiscoverySnapshot:
        return snapshot_from_state(state, capture_mode=self._capture_mode,
                                   tls_key_count=self._tls_key_count())

    # -- Live toast --------------------------------------------------------------

    def _arm_live_discovery_hint(self) -> None:
        """Schedule the "no TLS keys yet" toast when discovery fits this capture."""
        self._cancel_live_discovery_hint()
        state = self._screen._get_state()
        if discovery_unavailable_reason(state, profile_active=profile_active(state)):
            return
        generation, package = self._session_generation, state.target_package
        try:
            self._live_hint_timer = self._screen.set_timer(
                LIVE_HINT_DELAY_SECONDS,
                lambda: self._on_live_hint_timer(generation, package))
        except Exception:
            self._live_hint_timer = None

    def _on_live_hint_timer(self, generation: int, package: str) -> None:
        self._live_hint_timer = None
        if not should_show_live_hint(
                generation_matches=generation == self._session_generation,
                running=self._capture_state == self.STATE_RUNNING,
                tls_key_count=self._tls_key_count()):
            return
        try:
            self._screen.app.notify(texts.live_hint_text(package), severity="warning",
                                    timeout=LIVE_HINT_TOAST_SECONDS)
        except Exception:
            pass

    def _cancel_live_discovery_hint(self) -> None:
        timer, self._live_hint_timer = self._live_hint_timer, None
        if timer is not None:
            try:
                timer.stop()
            except Exception:
                pass

    # -- "D" -----------------------------------------------------------------------

    def discovery_request_snapshot(self) -> DiscoverySnapshot | None:
        """What ``D`` would discover: the live/configured target, else the last ended one."""
        state = self._screen._get_state()
        if self.capture_in_flight or getattr(state, "target_package", ""):
            return self._discovery_snapshot(state)
        return self._last_discovery_snapshot

    def discovery_action_available(self) -> bool:
        """True when ``D`` can open the wizard (drives the footer)."""
        snapshot = self.discovery_request_snapshot()
        return snapshot is not None and discovery_unavailable_reason(
            snapshot, profile_active=snapshot.profile_active) is None

    def request_discovery(self) -> None:
        """``D``: explain why not, confirm stopping a capture, or open the wizard."""
        snapshot = self.discovery_request_snapshot() or DiscoverySnapshot()
        reason = discovery_unavailable_reason(snapshot, profile_active=snapshot.profile_active)
        if reason:
            self._toast(reason, severity="warning")
            return
        if self._capture_state == self.STATE_RUNNING:
            self._confirm_stop_for_discovery(snapshot)
        elif self.capture_in_flight:
            self.restart_when_stopped(lambda: self.open_discovery_wizard(snapshot))
        else:
            self.open_discovery_wizard(snapshot)

    def _confirm_stop_for_discovery(self, snapshot: DiscoverySnapshot) -> None:
        from .modals.discovery_offer_modal import DiscoveryOfferModal

        def _on_choice(confirmed) -> None:
            if confirmed:
                self.restart_when_stopped(lambda: self.open_discovery_wizard(snapshot))

        self._screen.app.push_screen(DiscoveryOfferModal.stop_capture(), callback=_on_choice)

    # -- End-of-capture offer -------------------------------------------------------

    def _remember_ended_discovery(self, snapshot: DiscoverySnapshot) -> None:
        if snapshot.target_package:
            self._last_discovery_snapshot = snapshot

    def _discovery_offer(self, snapshot: DiscoverySnapshot, restart):
        """``(DiscoveryOfferModal, callback)`` after a keyless Android capture, else None."""
        if not should_offer_at_end(snapshot, restart_pending=restart is not None):
            return None
        from .modals.discovery_offer_modal import DiscoveryOfferModal

        def _on_choice(accepted) -> None:
            if accepted:
                self.open_discovery_wizard(snapshot)

        return DiscoveryOfferModal.end_of_capture(snapshot.target_package), _on_choice

    # -- Wizard ------------------------------------------------------------------------

    def open_discovery_wizard(self, snapshot: DiscoverySnapshot) -> None:
        from .modals.discovery_wizard_modal import DiscoveryWizardModal
        self._screen.app.push_screen(
            DiscoveryWizardModal(snapshot),
            callback=lambda result: self._on_discovery_wizard_result(snapshot, result))

    def _on_discovery_wizard_result(self, snapshot: DiscoverySnapshot, result) -> None:
        action = getattr(result, "action", None)
        if action is None:
            return
        self._screen._get_activity_log().log_info(texts.saved_text(result.profile_path))
        if action == "save":
            self._toast(texts.saved_text(result.profile_path))
            return
        restart = lambda: self.restart_with_profile(snapshot, result.profile_path)  # noqa: E731
        if self.capture_in_flight:
            self.restart_when_stopped(restart)
        else:
            restart()

    def restart_with_profile(self, snapshot: DiscoverySnapshot, profile_path: str) -> None:
        """Start a spawn-mode profile capture of the snapshot's package."""
        state = self._screen._get_state()
        if not snapshot.spawn:
            self._toast(texts.SPAWN_SWITCH_NOTICE, severity="warning")
        package = snapshot.target_package
        self._screen._apply_target(package, package, is_spawn=True, package=package)
        apply_snapshot_for_profile_restart(state, snapshot, profile_path)
        if snapshot.capture_mode or snapshot.keylog_path or snapshot.pcap_path:
            self._screen._apply_mode(snapshot.capture_mode,
                                     mode_display(snapshot.capture_mode), mode_config(snapshot))
        self.reset_capture_state()
        self._screen._start_capture(state)
