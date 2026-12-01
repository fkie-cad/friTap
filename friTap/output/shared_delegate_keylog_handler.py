#!/usr/bin/env python3

"""``<keylog>.shared``: key material of shared system processes (``--include-shared-delegates``).

Shared system processes (GMS, Play Store, ...) serve many apps, so their keys are
not attributable to the target. They arrive as :class:`SharedDelegateKeylogEvent`
(never as :class:`KeylogEvent`), so the main keylog never sees them; this handler
writes them as ordinary NSS keylog lines under a ``#`` comment header that
Wireshark skips.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..text_safety import visible_controls
from .keylog_handler import KeylogOutputHandler

if TYPE_CHECKING:
    from ..events import EventBus
    from .keylog_format import KeylogFormatter
    from .shared_keylog_writer import SharedKeylogWriter


def shared_delegate_header(target: str) -> str:
    """The comment line opening a shared-delegate keylog (escaped, single line)."""
    shown = visible_controls(target or "the target")
    return f"# friTap shared delegates: not attributable to {shown}"


class SharedKeylogOutputHandler(KeylogOutputHandler):
    """Writes :class:`SharedDelegateKeylogEvent` key lines to their own file (own deduplicator)."""

    def __init__(self, keylog_path: str, formatter: "KeylogFormatter", target: str) -> None:
        super().__init__(keylog_path, formatter)
        self._shared_header = shared_delegate_header(target)

    def setup(self, event_bus: "EventBus") -> None:
        from ..events import SharedDelegateKeylogEvent
        event_bus.subscribe(SharedDelegateKeylogEvent, self.on_keylog, priority=10)

    def _is_relabel_subject(self) -> bool:
        """Never re-open after close: a late key must not truncate the finished ``<keylog>.shared``."""
        return True

    def _write_header(self, writer: "SharedKeylogWriter") -> None:
        try:
            writer.write_header_once(self._shared_header)
        except OSError as e:
            self._logger.warning("Failed to write shared keylog header: %s", e)
        super()._write_header(writer)
