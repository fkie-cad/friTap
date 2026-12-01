"""Host-side symbol recovery for stripped libraries (MiniDebugInfo fallback).

Device access is in :mod:`friTap.symbols.device_library` (imported lazily so
the pure parsers stay free of adb/subprocess imports).
"""

from .minidebuginfo import (
    DEFAULT_LEARNED_NAMES,
    DebugDataError,
    arch_of,
    build_id_of,
    decompress_debugdata,
    learned_entry_from_library,
    minidebuginfo_symbols,
    read_gnu_debugdata,
    resolve_symbol,
    symbols_from_elf,
)

__all__ = [
    "DEFAULT_LEARNED_NAMES",
    "DebugDataError",
    "arch_of",
    "build_id_of",
    "decompress_debugdata",
    "learned_entry_from_library",
    "minidebuginfo_symbols",
    "read_gnu_debugdata",
    "resolve_symbol",
    "symbols_from_elf",
]
