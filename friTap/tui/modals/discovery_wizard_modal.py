#!/usr/bin/env python3

"""Process-discovery wizard: find the processes that carry an Android app's TLS.

Phases (reactive ``phase``): ``explain`` (why, duration choice) -> ``starting``
-> ``baseline`` (keep the app idle) -> ``interact`` (use the app) ->
``results`` (pick processes, restart or save) or ``error``. Discovery runs
tlsLibHunter on a worker thread; its ``on_phase`` callbacks and the result
come back through ``app.call_from_thread``. Cancel sets an Event that the
engine's sleep honours, so the worker ends quietly.

Dismisses with a :class:`DiscoveryWizardResult` (``action`` None on cancel).
Device strings (process names, evidence, errors) are escaped by
:mod:`friTap.tui.discovery_texts`.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

try:
    from textual.app import ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical, VerticalScroll
    from textual.reactive import reactive
    from textual.widgets import (
        Button,
        Input,
        RadioButton,
        RadioSet,
        SelectionList,
        Static,
    )
    TEXTUAL_AVAILABLE = True
except ImportError:
    TEXTUAL_AVAILABLE = False

from friTap.tui import discovery_texts as texts
from friTap.tui.discovery_guidance import (
    BASELINE_SECONDS,
    DEFAULT_DURATION,
    DURATION_CHOICES,
    DiscoverySnapshot,
    DiscoveryWizardResult,
    default_profile_path,
    filtered_document,
    make_cancellable_sleep,
    selectable_rows,
    shared_rows,
)

# Widgets shown per phase (everything else in _PHASE_WIDGETS is hidden).
_PHASE_WIDGETS = {
    "explain": {"#duration-set", "#btn-start", "#btn-cancel"},
    "starting": {"#btn-cancel"},
    "baseline": {"#btn-cancel"},
    "interact": {"#btn-cancel"},
    "results": {"#target-line", "#candidate-list", "#shared-text", "#gaps-text",
                "#save-row", "#btn-restart", "#btn-save", "#btn-cancel"},
    "empty": {"#gaps-text", "#btn-close"},
    "error": {"#btn-close"},
}
_ALL_PHASE_WIDGETS = sorted(set().union(*_PHASE_WIDGETS.values()))
_COUNTDOWN_PHASES = ("baseline", "interact")


def visible_widgets(phase: str) -> set:
    """CSS ids shown in *phase* (pure, for tests)."""
    return set(_PHASE_WIDGETS.get(phase, ()))


def error_text_for(exc: BaseException) -> str:
    """The error page text for a discovery exception (message escaped)."""
    from friTap.android_discovery import DiscoveryUnavailableError, untrusted_excerpt
    if isinstance(exc, DiscoveryUnavailableError):
        return texts.unavailable_error_text(str(exc))
    return texts.failed_error_text(untrusted_excerpt(exc))


if TEXTUAL_AVAILABLE:
    from friTap.tui.themes import c

    from .base import FriTapModal

    class DiscoveryWizardModal(FriTapModal[DiscoveryWizardResult]):
        """Guided Android process discovery for one target package."""

        DEFAULT_CSS = """
        DiscoveryWizardModal > #modal-container {
            width: 90;
            height: auto;
            max-height: 90%;
        }
        DiscoveryWizardModal #wizard-body { height: auto; max-height: 30; }
        DiscoveryWizardModal #wizard-text { margin: 1 0; }
        DiscoveryWizardModal #candidate-list { height: auto; max-height: 12; }
        DiscoveryWizardModal #save-row { height: auto; margin-top: 1; }
        DiscoveryWizardModal #save-path { width: 1fr; }
        DiscoveryWizardModal #wizard-status { color: $warning; height: auto; }
        """

        BINDINGS = [Binding("escape", "cancel", "Cancel", show=True)]

        phase: reactive[str] = reactive("explain")

        def __init__(self, snapshot: DiscoverySnapshot, **kwargs) -> None:
            super().__init__(**kwargs)
            self._snapshot = snapshot
            self._package = snapshot.target_package
            self._duration = DEFAULT_DURATION
            self._cancel = threading.Event()
            self._countdown = None
            self._seconds_left = 0
            self._document: dict = {}
            self._error_text = ""

        # -- Layout ---------------------------------------------------------

        def compose(self) -> ComposeResult:
            with Vertical(id="modal-container"):
                yield Static(f"[bold {c('primary')}]{texts.WIZARD_TITLE}[/]",
                             classes="modal-title")
                with VerticalScroll(id="wizard-body"):
                    yield Static("", id="wizard-text")
                    yield from self._compose_duration()
                    yield Static("", id="target-line")
                    yield Static(texts.SELECT_HEADER, id="select-header")
                    yield SelectionList(id="candidate-list")
                    yield Static("", id="shared-text")
                    yield Static("", id="gaps-text")
                    with Horizontal(id="save-row"):
                        yield Static(texts.SAVE_PATH_LABEL)
                        yield Input(self._default_path(), id="save-path")
                    yield Static("", id="wizard-status")
                with Horizontal(classes="button-row"):
                    yield Button(texts.BUTTON_START, id="btn-start", variant="primary")
                    yield Button(texts.BUTTON_RESTART, id="btn-restart", variant="primary")
                    yield Button(texts.BUTTON_SAVE, id="btn-save")
                    yield Button(texts.BUTTON_CLOSE, id="btn-close")
                    yield Button(texts.BUTTON_CANCEL, id="btn-cancel")

        def _compose_duration(self):
            with RadioSet(id="duration-set"):
                for seconds in DURATION_CHOICES:
                    yield RadioButton(f"{seconds} s", value=seconds == DEFAULT_DURATION,
                                      id=f"duration-{seconds}")

        def _default_path(self) -> str:
            return default_profile_path(self._package, self._snapshot.keylog_path)

        def on_mount(self) -> None:
            self._render_phase()
            try:
                self.query_one("#btn-start", Button).focus()
            except Exception:
                pass

        # -- Phase rendering -------------------------------------------------

        def watch_phase(self, _phase: str) -> None:
            try:
                self._render_phase()
            except Exception:
                pass

        def _render_phase(self) -> None:
            shown = visible_widgets(self.phase)
            for selector in _ALL_PHASE_WIDGETS:
                self.query_one(selector).display = selector in shown
            self.query_one("#select-header").display = "#candidate-list" in shown
            self.query_one("#wizard-text", Static).update(self._phase_text())
            if self.phase not in ("results",):
                self._set_status("")

        def _phase_text(self) -> str:
            if self.phase == "explain":
                return texts.explain_text(self._package, BASELINE_SECONDS) + \
                    f"\n\n{texts.DURATION_LABEL}"
            if self.phase == "starting":
                return texts.STARTING_TEXT
            if self.phase == "baseline":
                return texts.baseline_text(self._package, self._seconds_left)
            if self.phase == "interact":
                return texts.interact_text(self._package, self._seconds_left)
            if self.phase == "empty":
                return texts.nothing_found_text(self._package)
            if self.phase == "error":
                return self._error_text
            return ""

        def _set_status(self, text: str) -> None:
            self.query_one("#wizard-status", Static).update(text)

        # -- Countdown (Textual thread) ----------------------------------------

        def _enter_engine_phase(self, name: str) -> None:
            """``on_phase`` from the engine, marshalled onto the Textual thread."""
            if self._cancel.is_set() or name not in _COUNTDOWN_PHASES:
                return
            seconds = BASELINE_SECONDS if name == "baseline" else self._duration
            self._start_countdown(seconds)
            self.phase = name
            self._render_phase()

        def _start_countdown(self, seconds: int) -> None:
            self._stop_countdown()
            self._seconds_left = int(seconds)
            self._countdown = self.set_interval(1.0, self._tick)

        def _tick(self) -> None:
            self._seconds_left = max(0, self._seconds_left - 1)
            if self.phase in _COUNTDOWN_PHASES:
                self.query_one("#wizard-text", Static).update(self._phase_text())

        def _stop_countdown(self) -> None:
            if self._countdown is not None:
                self._countdown.stop()
                self._countdown = None

        # -- Worker ----------------------------------------------------------

        def _start_discovery(self) -> None:
            self._duration = self._chosen_duration()
            self.phase = "starting"
            self.run_worker(self._run_discovery, thread=True)

        def _chosen_duration(self) -> int:
            pressed = self.query_one("#duration-set", RadioSet).pressed_button
            if pressed is None or not pressed.id:
                return DEFAULT_DURATION
            return int(pressed.id.rsplit("-", 1)[1])

        def _run_discovery(self) -> None:
            """Worker thread: run tlsLibHunter discovery and hand the outcome back."""
            from friTap import android_discovery
            try:
                document = android_discovery.discover_profile_document(
                    self._snapshot.device_id or None, self._package, self._duration,
                    baseline=BASELINE_SECONDS, on_phase=self._on_engine_phase,
                    sleep=make_cancellable_sleep(self._cancel))
            except Exception as exc:  # noqa: BLE001 - every failure becomes the error page
                if not self._cancel.is_set():
                    self.app.call_from_thread(self._show_error, error_text_for(exc))
                return
            if not self._cancel.is_set():
                self.app.call_from_thread(self._show_results, document)

        def _on_engine_phase(self, name: str) -> None:
            if not self._cancel.is_set():
                self.app.call_from_thread(self._enter_engine_phase, str(name))

        def _show_error(self, text: str) -> None:
            self._stop_countdown()
            self._error_text = text
            self.phase = "error"
            self._render_phase()
            self._focus("#btn-close")

        def _show_results(self, document: dict) -> None:
            from friTap.android_discovery import gap_lines, profile_from_dict
            self._stop_countdown()
            self._document = document
            rows = selectable_rows(document)
            self._fill_results(rows, gap_lines(profile_from_dict(document)))
            self.phase = "results" if rows else "empty"
            self._render_phase()
            self._focus("#btn-restart" if rows else "#btn-close")

        def _fill_results(self, rows: list, gaps: list) -> None:
            self.query_one("#target-line", Static).update(texts.target_line(self._package))
            selection = self.query_one("#candidate-list", SelectionList)
            selection.clear_options()
            selection.add_options([
                (texts.candidate_label(row.role, row.process, row.pid, row.detail),
                 row.process, True) for row in rows])
            shared = shared_rows(self._document)
            shared_text = "\n".join([texts.SHARED_HEADER,
                                     *(texts.shared_line(r.process, r.pid) for r in shared)])
            self.query_one("#shared-text", Static).update(shared_text if shared else "")
            self.query_one("#gaps-text", Static).update(texts.gaps_warning(gaps) if gaps else "")

        def _focus(self, selector: str) -> None:
            try:
                self.query_one(selector, Button).focus()
            except Exception:
                pass

        # -- Finishing ----------------------------------------------------------

        def selected_processes(self) -> list:
            return list(self.query_one("#candidate-list", SelectionList).selected)

        def _finish(self, action: str) -> None:
            selected = self.selected_processes()
            if not selected:
                self._set_status(texts.NO_SELECTION_WARNING)
                return
            path = os.path.expanduser(self.query_one("#save-path", Input).value.strip()
                                      or self._default_path())
            document = filtered_document(self._document, selected)
            try:
                from friTap.agent_api.services.process_discovery import (
                    write_profile_document,
                )
                write_profile_document(document, Path(path))
            except OSError as exc:
                self._set_status(texts.save_failed_text(str(exc)))
                return
            self.dismiss(DiscoveryWizardResult(action=action, profile_path=path,
                                               document=document))

        def action_cancel(self) -> None:
            self._cancel.set()
            self._stop_countdown()
            self.dismiss(DiscoveryWizardResult(action=None))

        def on_input_submitted(self, event: Input.Submitted) -> None:
            event.stop()
            self._finish("restart")

        def on_button_pressed(self, event: Button.Pressed) -> None:
            button = event.button.id
            if button == "btn-start":
                self._start_discovery()
            elif button == "btn-restart":
                self._finish("restart")
            elif button == "btn-save":
                self._finish("save")
            else:  # btn-cancel / btn-close
                self.action_cancel()
