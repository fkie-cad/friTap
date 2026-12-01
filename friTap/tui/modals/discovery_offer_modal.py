#!/usr/bin/env python3

"""Yes/no modal of the process-discovery guidance.

Used for the end-of-capture offer ("No TLS keys were captured ... Find those
processes?") and for confirming that ``D`` may stop a running capture.
Returns True (yes) or False (no / Esc). The body is Textual markup built by
:mod:`friTap.tui.discovery_texts`, which escapes device strings.
"""

from __future__ import annotations

try:
    from textual.app import ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical
    from textual.widgets import Button, Static
    TEXTUAL_AVAILABLE = True
except ImportError:
    TEXTUAL_AVAILABLE = False

if TEXTUAL_AVAILABLE:
    from friTap.tui import discovery_texts as texts
    from friTap.tui.themes import c

    from .base import FriTapModal

    class DiscoveryOfferModal(FriTapModal[bool]):
        """Ask one yes/no question about process discovery."""

        DEFAULT_CSS = """
        DiscoveryOfferModal > #modal-container {
            width: 66;
            height: auto;
            max-height: 80%;
        }
        DiscoveryOfferModal .modal-body {
            margin: 1 0;
        }
        """

        BINDINGS = [Binding("escape", "cancel", "Not now", show=True)]

        def __init__(self, title: str, body: str, yes_label: str, no_label: str,
                     **kwargs) -> None:
            super().__init__(**kwargs)
            self._title = title
            self._body = body
            self._yes_label = yes_label
            self._no_label = no_label

        @classmethod
        def end_of_capture(cls, package: str) -> "DiscoveryOfferModal":
            return cls(texts.OFFER_TITLE, texts.offer_body(package),
                       texts.OFFER_YES, texts.OFFER_NO)

        @classmethod
        def stop_capture(cls) -> "DiscoveryOfferModal":
            return cls(texts.STOP_CONFIRM_TITLE, texts.STOP_CONFIRM_BODY,
                       texts.STOP_CONFIRM_YES, texts.STOP_CONFIRM_NO)

        def compose(self) -> ComposeResult:
            with Vertical(id="modal-container"):
                yield Static(f"[bold {c('primary')}]{self._title}[/]", classes="modal-title")
                yield Static(self._body, classes="modal-body", id="offer-body")
                with Horizontal(classes="button-row"):
                    yield Button(self._yes_label, id="btn-yes", variant="primary")
                    yield Button(self._no_label, id="btn-no", variant="default")

        def _auto_focus(self) -> None:
            try:
                self.query_one("#btn-yes", Button).focus()
            except Exception:
                pass

        def action_cancel(self) -> None:
            self.dismiss(False)

        def on_button_pressed(self, event: Button.Pressed) -> None:
            self.dismiss(event.button.id == "btn-yes")
