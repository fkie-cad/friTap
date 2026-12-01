"""User-facing text of the TUI's Android process-discovery guidance.

All strings of the feature live here so a later localization pass has one
place to translate. Values that come from the device or the command line
(package names, process names, error messages) are untrusted: every builder
escapes them with :func:`safe_static_text` (Textual markup) before they are
interpolated.
"""

from __future__ import annotations

from friTap.tui.widgets.wire_text import safe_static_text

PIP_INSTALL_COMMAND = "pip install -U 'tlsLibHunter>=0.4.2'"

# -- Binding / help -----------------------------------------------------------

BINDING_LABEL = "Find TLS processes"
HELP_LINE = "Find the processes that carry an Android app's TLS (process discovery)"

# -- Why "D" is not available -------------------------------------------------

UNAVAILABLE_NOT_ANDROID = (
    "Process discovery needs an Android device connected over USB. "
    "Press d to select one.")
UNAVAILABLE_NO_PACKAGE = (
    "Process discovery needs the target's Android package name "
    "(e.g. com.example.app). Spawn or attach to an app first.")
UNAVAILABLE_PROFILE_ACTIVE = (
    "This capture already uses a discovery profile.")

# -- Confirm stopping a running capture ---------------------------------------

STOP_CONFIRM_TITLE = "Find TLS processes"
STOP_CONFIRM_BODY = "Stop the capture and run discovery?"
STOP_CONFIRM_YES = "Stop and discover"
STOP_CONFIRM_NO = "Keep capturing"

# -- End-of-capture offer -----------------------------------------------------

OFFER_TITLE = "No TLS keys captured"
OFFER_YES = "Find processes"
OFFER_NO = "Not now"

# -- Wizard -------------------------------------------------------------------

WIZARD_TITLE = "Find TLS processes"
BUTTON_START = "Start"
BUTTON_CANCEL = "Cancel"
BUTTON_CLOSE = "Close"
BUTTON_RESTART = "Restart capture"
BUTTON_SAVE = "Save profile only"
DURATION_LABEL = "How long to use the app (seconds):"
SAVE_PATH_LABEL = "Profile file:"
STARTING_TEXT = "Starting discovery on the device..."
SHARED_HEADER = "Reported only - these serve many apps and are never hooked:"
SELECT_HEADER = "Processes to capture together with the target:"
NO_SELECTION_WARNING = "Select at least one process, or press Cancel."
SPAWN_SWITCH_NOTICE = ("Switching to spawn mode: a profile capture launches the "
                       "app fresh.")


def _pkg(package: str) -> str:
    return f"[bold]{safe_static_text(package)}[/]"


def live_hint_text(package: str) -> str:
    """The toast shown when a running capture has seen no TLS key yet."""
    return (f"No TLS keys yet from {_pkg(package)}. The app may hand its TLS to "
            "another process. Press D to find those processes.")


def offer_body(package: str) -> str:
    """Body of the end-of-capture discovery offer."""
    return (f"No TLS keys were captured from {_pkg(package)}.\n\n"
            "Many Android apps hand their TLS to another app's process "
            "(e.g. Gemini -> Google app). Find those processes and restart "
            "the capture with them?")


def explain_text(package: str, baseline_seconds: int) -> str:
    """The wizard's first page: what discovery does and what the user must do."""
    return (
        f"Some apps, like Gemini, let another app's process make their TLS "
        f"connections. Discovery watches the device to find the processes "
        f"that carry the traffic of {_pkg(package)}.\n\n"
        "- It needs [bold]root[/] (su) on the device.\n"
        "- No Frida is injected while it runs.\n"
        f"- First keep the app idle for {baseline_seconds} s, then use it "
        "(open it, send a prompt, reload).")


def baseline_text(package: str, seconds_left: int) -> str:
    return f"Keep {_pkg(package)} idle (don't touch it) - {seconds_left} s"


def interact_text(package: str, seconds_left: int) -> str:
    return (f"Use {_pkg(package)} now: open it, send a prompt / reload - "
            f"{seconds_left} s")


def unavailable_error_text(message: str) -> str:
    """tlsLibHunter (with process discovery) is not installed."""
    return ("Process discovery needs tlsLibHunter with its discovery engine.\n\n"
            f"Install it with:\n  [bold]{safe_static_text(PIP_INSTALL_COMMAND)}[/]\n\n"
            f"{safe_static_text(message)}")


def failed_error_text(message: str) -> str:
    """Discovery failed on the device (adb, root, engine error)."""
    return (f"Process discovery failed:\n{safe_static_text(message)}\n\n"
            "Check that adb reaches the device and that it is rooted (su).")


def candidate_label(role: str, process: str, pid: int, detail: str) -> str:
    """One SelectionList prompt (Textual markup; device strings escaped)."""
    suffix = f"  - {safe_static_text(detail)}" if detail else ""
    return (f"{safe_static_text(role)}: {safe_static_text(process)} "
            f"(pid {int(pid)}){suffix}")


def shared_line(process: str, pid: int) -> str:
    return f"  {safe_static_text(process)} (pid {int(pid)})"


def target_line(package: str) -> str:
    return f"Target: {_pkg(package)} (always included)"


def gaps_warning(lines: list) -> str:
    """Warning block for ``gap_lines`` output (already escaped and capped)."""
    body = "\n".join(f"  {safe_static_text(line)}" for line in lines)
    return f"[bold]Discovery incomplete:[/]\n{body}"


def nothing_found_text(package: str) -> str:
    return (f"Discovery found no process besides {_pkg(package)} itself.\n\n"
            "Try a capture with Library Scan (--library-scan) for renamed or "
            "statically linked TLS libraries, or check whether the app pins "
            "certificates and needs a pinning bypass.")


def saved_text(path: str) -> str:
    return (f"Discovery profile saved to {safe_static_text(path)}. "
            f"Use it with --profile {safe_static_text(path)}")


def save_failed_text(message: str) -> str:
    return f"Could not save the profile: {safe_static_text(message)}"
