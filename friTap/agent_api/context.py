"""Per-call policy for agent API tools.

Adapters build one :class:`ToolContext` from their command line (``--root``, ``--allow-capture``,
``--allow-target``, ``--allow-secrets``, ``--allow-values``, ``--allow-shared-delegates``) and pass it to every
:func:`friTap.agent_api.call`. Handlers read policy from it, not from globals.

Per-call controls (progress reporting and cooperative cancellation) live in :class:`CallControl`, held
by ``ToolContext.call``. Adapters that support them (MCP) give each call its own copy via
``dataclasses.replace(context, call=CallControl(...))``; everywhere else the default is a no-op.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Callable, Optional

from friTap.agent_api.errors import ToolError
from friTap.exit_codes import EXIT_RUNTIME_ERROR

DEFAULT_MAX_RESPONSE_BYTES = 65536

#: ``progress(done, total, message)``: forwards one progress report to the client.
ProgressSink = Callable[[float, Optional[float], Optional[str]], None]


class CallCancelled(ToolError):
    """The client cancelled the call; handlers raise it when they notice (error_type ``cancelled``)."""

    def __init__(self, error: str = "tool call cancelled by the client") -> None:
        super().__init__(error, "cancelled", exit_code=EXIT_RUNTIME_ERROR)


class CallControl:
    """Transport-agnostic progress and cancellation for one tool call.

    ``report_progress`` forwards to ``progress`` (if any), dropping reports that do not increase
    ``done`` (clients require monotonically increasing progress) and reports after cancellation.
    ``cancel()`` sets the cooperative flag that long-running handlers poll via ``cancelled``.
    """

    def __init__(self, progress: ProgressSink | None = None) -> None:
        self._progress = progress
        self._last_done: float | None = None
        self._cancel_event = threading.Event()

    @property
    def cancelled(self) -> bool:
        """True once the call was cancelled."""
        return self._cancel_event.is_set()

    def cancel(self) -> None:
        """Ask the handler to stop (it notices at its next check)."""
        self._cancel_event.set()

    def raise_if_cancelled(self) -> None:
        """Raise :class:`CallCancelled` when the call was cancelled."""
        if self.cancelled:
            raise CallCancelled()

    def wait(self, seconds: float) -> bool:
        """Sleep up to ``seconds``, waking early on cancellation; True if cancelled."""
        return self._cancel_event.wait(max(seconds, 0.0))

    def report_progress(self, done: float, total: float | None = None,
                        message: str | None = None) -> None:
        """Report ``done`` units of work (of ``total``, when known) with an optional ``message``."""
        if self._progress is None or self.cancelled:
            return
        if self._last_done is not None and done <= self._last_done:
            return
        self._last_done = done
        self._progress(done, total, message)


@dataclass(frozen=True)
class ToolContext:
    """Sandbox and permission settings for one tool call.

    ``root``: tap paths and exports must resolve inside it. ``allow_targets``: fnmatch patterns
    (empty = every target). ``allow_secrets``: key material (keylog export) may be produced.
    ``allow_values``: ``show_values=true`` may return unredacted finding values; True in-process and
    for ``fritap q`` (the local user owns the data), False by default for MCP/REST servers.
    ``allow_shared_delegates``: ``start_capture`` may set ``include_shared_delegates`` (also hook
    shared system processes); off unless the adapter was started with ``--allow-shared-delegates``.
    ``call``: this call's :class:`CallControl` (progress + cancellation; a no-op by default).
    """

    root: Path = field(default_factory=Path.cwd)
    allow_capture: bool = True
    allow_targets: tuple[str, ...] = ()
    allow_secrets: bool = False
    allow_values: bool = True
    allow_shared_delegates: bool = False
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    call: CallControl = field(default_factory=CallControl, compare=False, repr=False)

    @property
    def cancelled(self) -> bool:
        """True once the client cancelled this call (see :class:`CallControl`)."""
        return self.call.cancelled

    def report_progress(self, done: float, total: float | None = None,
                        message: str | None = None) -> None:
        """Forward a progress report for this call (a no-op unless the adapter supports progress)."""
        self.call.report_progress(done, total, message)

    def target_allowed(self, target: str) -> bool:
        """True if ``target`` matches the allow-list (or the list is empty)."""
        if not self.allow_targets:
            return True
        return any(fnmatch(target, pattern) for pattern in self.allow_targets)


__all__ = ["ToolContext", "CallControl", "CallCancelled", "ProgressSink", "DEFAULT_MAX_RESPONSE_BYTES"]
