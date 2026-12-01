#!/usr/bin/env python3

"""
Main TUI application for friTap.

Launch with `fritap` (no arguments) for the interactive experience.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional

import platformdirs

if TYPE_CHECKING:
    from ..events import EventBus

try:
    from textual.app import App, ComposeResult  # noqa: F401
    from textual.binding import Binding
    from textual.widgets import Footer, Header  # noqa: F401
    TEXTUAL_AVAILABLE = True
except ImportError:
    TEXTUAL_AVAILABLE = False


@dataclass
class AppState:
    """Shared state across TUI screens."""

    # Mode
    mode: str = "capture"  # "capture", "inspect", "patterns"

    # Target
    target: str = ""
    target_display: str = ""   # Human-readable name for UI (e.g. "Chrome")
    spawn: bool = False
    device_type: str = "local"  # "local", "usb", "remote"
    device_id: str = ""        # Frida device ID (e.g. "emulator-5554")
    device_name: str = ""      # Human-readable name (e.g. "Pixel 6")
    device_platform: str = ""  # "android", "ios", "linux", "macos", "windows"

    # Output config
    pcap_path: str = ""
    keylog_path: str = ""
    json_path: str = ""
    verbose: bool = False
    debug_log: bool = False
    live: bool = False
    live_mode: str = ""  # "", "wireshark", "live_pcapng"
    full_capture: bool = False
    owner_capture: bool = False  # Android/Linux: per-app (UID) kernel-scoped keys + PCAP
    protocol: str = "tls"  # "tls", "ipsec", "ssh", "auto" (primary)
    # Full protocol set this capture writes keys for; kept in sync with `protocol`.
    # The post-capture keylog resolver reads it to match the write side, which
    # splits by config.protocols (see capture_controller._resolve_keylog_files).
    protocols: List[str] = field(default_factory=lambda: ["tls"])
    view_mode: str = "legacy"  # "legacy", "flow"
    library_scan: bool = False
    pairip_safe: bool = False  # Android-only: --pairip-safe PairIP workaround
    intercept: bool = True  # hook TLS/crypto functions (False = memory-scan-only run)
    memory_scan: bool = False  # --memory-scan: heap secret-scanner for recovered secrets
    memory_scan_patterns: Optional[str] = None  # optional pattern-file path (blank = shipped defaults)
    encapsulated_protocols: dict = field(default_factory=lambda: {"ohttp": True})
    quic_capture_mode: str = "stream"  # "stream" or "app-api"

    # Android process discovery: the target's package (when known), a discovery
    # profile (--profile) and extra spawn-gated packages (--also-package).
    target_package: str = ""
    profile_path: str = ""
    also_packages: list = field(default_factory=list)

    # Runtime
    session: Optional[object] = None
    event_bus: Optional["EventBus"] = None


if TEXTUAL_AVAILABLE:
    from .discovery_texts import BINDING_LABEL as DISCOVERY_BINDING_LABEL
    from .modals.quit_modal import QuitConfirmModal
    from .screens.main_screen import MainScreen
    from .themes import FRITAP_DARK, FRITAP_LIGHT, c, register_fritap_themes, set_theme

    class FriTapApp(App):
        """The friTap interactive TUI application."""

        TITLE = "friTap"
        SUB_TITLE = "Real-time key extraction and traffic decryption"
        CSS_PATH = "css/fritap.tcss"
        ENABLE_COMMAND_PALETTE = False

        BINDINGS = [
            Binding("q", "quit", "Quit", show=True),
            Binding("d", "device_select", "Device", show=False),
            Binding("a", "attach", "Attach", show=False),
            Binding("s", "spawn", "Spawn", show=False),
            Binding("1", "set_mode_1", "Full Capture", show=False),
            Binding("2", "set_mode_2", "Per-App (UID) Capture", show=False),
            Binding("3", "set_mode_3", "Keys Only", show=False),
            Binding("4", "set_mode_4", "Plaintext PCAP", show=False),
            Binding("5", "set_mode_5", "Live Wireshark", show=False),
            Binding("6", "set_mode_6", "Live PCAPNG", show=False),
            Binding("enter", "toggle_capture", "Start/Stop", show=False),
            Binding("escape", "escape_action", "Stop/Close", show=False),
            Binding("c", "clear_log", "Clear Console", show=False),
            Binding("i", "install_server", "Install Frida", show=False),
            Binding("v", "verbose_toggle", "Verbose", show=False),
            Binding("e", "experimental_toggle", "Experimental", show=False),
            Binding("p", "protocol_select", "Protocol", show=False),
            Binding("t", "toggle_theme", "Theme", show=False),
            Binding("question_mark", "show_help", "Help", show=True),
            Binding("y", "copy_log", "Copy Log", show=False),
            Binding("w", "save_tap", "Save .tap", show=False),
            Binding("o", "open_pcap", "Open PCAP", show=False),
            Binding("r", "restart_wizard", "Restart Wizard", show=False),
            # Fallback for MainScreen's D when its footer entry is hidden: explains why.
            Binding("D", "find_tls_processes", DISCOVERY_BINDING_LABEL, show=False),
        ]

        _THEME_CONFIG_PATH = Path(platformdirs.user_config_dir("friTap")) / "tui_prefs.json"

        def __init__(
            self,
            replay_file: str | None = None,
            pcap_to_tap_file: str | None = None,
            **kwargs,
        ) -> None:
            super().__init__(**kwargs)
            self._replay_file = replay_file
            self._pcap_to_tap_file = pcap_to_tap_file
            # Register themes before CSS is parsed so $fritap-* variables resolve
            register_fritap_themes(self)
            saved = self._load_theme_pref()
            if saved == "fritap-light":
                self.theme = "fritap-light"
                set_theme(FRITAP_LIGHT)
            else:
                self.theme = "fritap-dark"
                set_theme(FRITAP_DARK)

        def on_mount(self) -> None:
            """Start with the main screen."""
            self.app_state = AppState()
            self.push_screen(MainScreen(
                replay_file=self._replay_file,
                pcap_to_tap_file=self._pcap_to_tap_file,
            ))

        def action_toggle_theme(self) -> None:
            """Toggle between dark and light themes."""
            if self.theme == "fritap-dark":
                self.theme = "fritap-light"
                set_theme(FRITAP_LIGHT)
            else:
                self.theme = "fritap-dark"
                set_theme(FRITAP_DARK)
            self._save_theme_pref(self.theme)
            self._refresh_themed_widgets()

        def _refresh_themed_widgets(self) -> None:
            """Force re-render of all widgets that use c() for inline colors."""
            from textual.widgets import Static

            from .widgets.menu_panel import MenuPanel
            from .widgets.status_bar import StatusBar

            ms = self._main_screen()
            if not ms:
                return

            # Rebuild menu panel content (uses c() in markup)
            try:
                menu = ms.query_one("#menu-panel", MenuPanel)
                # Re-render the title with updated colors
                title = menu.query_one("#menu-title", Static)
                title.update(f"[bold {c('primary')}]friTap Interactive Menu[/]")
                menu._update_menu()
            except Exception:
                pass

            # Re-render status bar (uses c() in render())
            try:
                ms.query_one("#status-bar", StatusBar).refresh()
            except Exception:
                pass

            # Re-render activity title
            try:
                title = ms.query_one("#activity-title", Static)
                title.update(f"[bold {c('success')}]friTap Console[/]")
            except Exception:
                pass

        def _load_theme_pref(self) -> str:
            """Load saved theme preference, return theme name or empty string."""
            try:
                data = json.loads(self._THEME_CONFIG_PATH.read_text())
                return data.get("theme", "")
            except Exception:
                return ""

        def _save_theme_pref(self, theme_name: str) -> None:
            """Persist the current theme preference to disk."""
            try:
                self._THEME_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
                existing = {}
                if self._THEME_CONFIG_PATH.exists():
                    try:
                        existing = json.loads(self._THEME_CONFIG_PATH.read_text())
                    except Exception:
                        pass
                existing["theme"] = theme_name
                self._THEME_CONFIG_PATH.write_text(json.dumps(existing, indent=2) + "\n")
            except Exception:
                pass  # Non-critical — don't break UX for config save failures

        # -------------------------------------------------------
        # Action delegation to MainScreen
        # -------------------------------------------------------

        def _main_screen(self) -> Optional[MainScreen]:
            """Return the MainScreen if it's the active screen."""
            try:
                for screen in self.screen_stack:
                    if isinstance(screen, MainScreen):
                        return screen
            except Exception:
                pass
            return None

        def _delegate(self, action_name: str) -> None:
            """Forward an action to MainScreen by name."""
            ms = self._main_screen()
            if ms:
                getattr(ms, action_name)()

        def action_device_select(self) -> None:
            self._delegate("action_device_select")

        def action_attach(self) -> None:
            self._delegate("action_attach")

        def action_spawn(self) -> None:
            self._delegate("action_spawn")

        def action_set_mode_1(self) -> None:
            self._delegate("action_set_mode_1")

        def action_set_mode_2(self) -> None:
            self._delegate("action_set_mode_2")

        def action_set_mode_3(self) -> None:
            self._delegate("action_set_mode_3")

        def action_set_mode_4(self) -> None:
            self._delegate("action_set_mode_4")

        def action_set_mode_5(self) -> None:
            self._delegate("action_set_mode_5")

        def action_set_mode_6(self) -> None:
            self._delegate("action_set_mode_6")

        def action_toggle_capture(self) -> None:
            self._delegate("action_toggle_capture")

        def action_escape_action(self) -> None:
            if not isinstance(self.screen, MainScreen):
                return
            self._delegate("action_escape_action")

        def action_clear_log(self) -> None:
            self._delegate("action_clear_log")

        def action_install_server(self) -> None:
            self._delegate("action_install_server")

        def action_verbose_toggle(self) -> None:
            self._delegate("action_verbose_toggle")

        def action_experimental_toggle(self) -> None:
            self._delegate("action_experimental_toggle")

        def action_protocol_select(self) -> None:
            self._delegate("action_protocol_select")

        def action_show_help(self) -> None:
            self._delegate("action_show_help")

        def action_copy_log(self) -> None:
            self._delegate("action_copy_log")

        def action_save_tap(self) -> None:
            self._delegate("action_save_tap")

        def action_open_pcap(self) -> None:
            self._delegate("action_open_pcap")

        def action_find_tls_processes(self) -> None:
            self._delegate("action_find_tls_processes")

        def action_restart_wizard(self) -> None:
            self._delegate("action_restart_wizard")

        def action_quit(self) -> None:
            """Show quit confirmation modal before exiting."""
            if isinstance(self.screen, QuitConfirmModal):
                return

            ms = self._main_screen()
            if ms:
                def _on_result(result) -> None:
                    if result is True:
                        ms.stop_if_capturing()
                        self.exit()

                self.push_screen(QuitConfirmModal(), callback=_on_result)
                return
            super().action_quit()


    def run_tui(
        replay_file: str | None = None,
        pcap_to_tap_file: str | None = None,
    ) -> None:
        """Entry point to launch the TUI.

        Args:
            replay_file: If set, open this .tap file in replay mode
                         instead of starting a live capture wizard.
            pcap_to_tap_file: If set, launch the guided pcap-to-tap wizard for
                         this pcap/pcapng (convert -> open .tap) instead of the
                         live capture wizard.

        SSL_Logger configures console logging when the capture session
        starts; we don't pre-configure it here. While Textual owns the
        screen, console stream handlers are muted so stderr writes
        (e.g. verbose-mode hex dumps from ``ConsoleOutputHandler``)
        cannot corrupt the rendered screen.
        """
        if not TEXTUAL_AVAILABLE:
            import sys
            print("Error: The TUI requires the 'textual' package.")
            print("Install it with: pip install fritap[tui]  or  pip install textual>=0.86.0")
            sys.exit(1)
        from friTap.fritap_utility import mute_console_handlers
        app = FriTapApp(
            replay_file=replay_file,
            pcap_to_tap_file=pcap_to_tap_file,
        )
        try:
            with mute_console_handlers():
                app.run()
        except KeyboardInterrupt:
            pass

else:
    def run_tui(
        replay_file: str | None = None,
        pcap_to_tap_file: str | None = None,
    ) -> None:
        import sys
        print("Error: The TUI requires the 'textual' package.")
        print("Install it with: pip install fritap[tui]  or  pip install textual>=0.86.0")
        sys.exit(1)
