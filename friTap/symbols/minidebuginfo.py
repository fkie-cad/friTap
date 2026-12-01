"""MiniDebugInfo (``.gnu_debugdata``) symbol fallback for stripped Android libraries.

Android system libraries usually ship without ``.symtab`` but keep a
``.gnu_debugdata`` section: an xz-compressed mini ELF whose ``.symtab`` lists
local function symbols. This module turns those symbols into a
learned-offsets entry (:mod:`friTap.learned_offsets`) keyed like the agent keys
loaded modules (GNU build id, Frida ``Module.size``, Frida arch), so the agent
can hook e.g. ``ssl_log_secret`` without its slow locator. The agent still
re-verifies every RVA against the stored hash, so a wrong entry costs a scan,
never a misplaced hook.

Pure functions; device access lives in :mod:`friTap.symbols.device_library`.
Command line (writes the learned-offsets cache)::

    python -m friTap.symbols --serial SERIAL --lib /apex/.../libssl.so
    python -m friTap.symbols --local ./libssl.so
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import lzma
import os
import sys
from typing import Dict, Iterable, Mapping, Optional, Tuple, Union

from .. import learned_offsets
from .elf_reader import ElfError, ElfFile, parse_elf

logger = logging.getLogger("friTap.symbols")

DEBUGDATA_SECTION = ".gnu_debugdata"
#: Upper bound of a decompressed mini ELF (real ones are a few hundred KiB).
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
#: Upper bound of a library read from disk.
MAX_LIBRARY_BYTES = 256 * 1024 * 1024

# Hash windows, identical to agent/shared/learned_module_cache.ts:
# the SSL_read/SSL_write pair hashes bytes 0..31, named functions bytes 32..63.
PROLOGUE_HASH_BYTES = 32
FUNCTION_HASH_OFFSET = 32
FUNCTION_HASH_BYTES = 32

#: Symbol name -> learned item name the agent looks up (``learnedFunction``).
DEFAULT_LEARNED_NAMES: Mapping[str, str] = {
    "ssl_log_secret": "boringssl.ssl_log_secret",
}
#: Stored as the ``rvas``/``prologue_sha256`` pair when both are present.
PLAINTEXT_PAIR = learned_offsets.PLAINTEXT_FUNCTIONS

WantedNames = Union[Mapping[str, str], Iterable[str]]
Symbols = Dict[str, Tuple[int, int]]


class DebugDataError(ValueError):
    """``.gnu_debugdata`` could not be decompressed within the limits."""


# ---- section / compression / symbols ----------------------------------------

def _parse_or_none(elf_bytes: bytes) -> Optional[ElfFile]:
    try:
        return parse_elf(elf_bytes)
    except ElfError as exc:
        logger.debug("not a parseable ELF: %s", exc)
        return None


def read_gnu_debugdata(elf_bytes: bytes) -> Optional[bytes]:
    """The raw (compressed) ``.gnu_debugdata`` section, or None."""
    elf = _parse_or_none(elf_bytes)
    section = elf.section(DEBUGDATA_SECTION) if elf is not None else None
    if section is None or section.size == 0:
        return None
    try:
        return elf.section_bytes(section)
    except ElfError:
        return None


def decompress_debugdata(blob: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """xz/LZMA-decompress *blob*; raises DebugDataError when corrupt or above *max_bytes*."""
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
    try:
        data = decompressor.decompress(blob, max_length=max_bytes + 1)
    except lzma.LZMAError as exc:
        raise DebugDataError(f"corrupt .gnu_debugdata: {exc}") from exc
    if len(data) > max_bytes:
        raise DebugDataError(f".gnu_debugdata expands beyond {max_bytes} bytes")
    if not decompressor.eof:
        raise DebugDataError("truncated .gnu_debugdata")
    return data


def symbols_from_elf(elf_bytes: bytes) -> Symbols:
    """``name -> (value, size)`` of the STT_FUNC symbols in *elf_bytes*' ``.symtab``."""
    elf = _parse_or_none(elf_bytes)
    if elf is None:
        return {}
    try:
        return elf.function_symbols()
    except ElfError as exc:
        logger.debug("unreadable .symtab: %s", exc)
        return {}


def build_id_of(elf_bytes: bytes) -> Optional[str]:
    elf = _parse_or_none(elf_bytes)
    return elf.gnu_build_id() if elf is not None else None


def arch_of(elf_bytes: bytes) -> Optional[str]:
    """Frida ``Process.arch`` name of the ELF machine, or None."""
    elf = _parse_or_none(elf_bytes)
    return elf.frida_arch() if elf is not None else None


def minidebuginfo_symbols(elf_bytes: bytes) -> Symbols:
    """Function symbols of the embedded mini ELF, or {} without (usable) debugdata."""
    blob = read_gnu_debugdata(elf_bytes)
    if blob is None:
        return {}
    try:
        return symbols_from_elf(decompress_debugdata(blob))
    except DebugDataError as exc:
        logger.debug("%s", exc)
        return {}


# ---- learned entry -----------------------------------------------------------

def _read_library(path_or_bytes) -> Optional[bytes]:
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        return bytes(path_or_bytes)
    try:
        if os.path.getsize(path_or_bytes) > MAX_LIBRARY_BYTES:
            logger.warning("%s is larger than %d bytes; skipped", path_or_bytes, MAX_LIBRARY_BYTES)
            return None
        with open(path_or_bytes, "rb") as fh:
            return fh.read(MAX_LIBRARY_BYTES + 1)
    except OSError as exc:
        logger.warning("cannot read %s: %s", path_or_bytes, exc)
        return None


def _item_names(wanted_names: WantedNames) -> Dict[str, str]:
    """Symbol -> learned item name; plain names resolve through DEFAULT_LEARNED_NAMES."""
    if isinstance(wanted_names, Mapping):
        return dict(wanted_names)
    return {name: DEFAULT_LEARNED_NAMES[name] for name in wanted_names if name in DEFAULT_LEARNED_NAMES}


def _mangled_function_name(symbol: str) -> Optional[str]:
    """Unqualified name of an Itanium-mangled ``_Z<n>name`` / ``_ZN<n>ns..<n>nameE`` symbol.

    BoringSSL compiles as C++, so ``ssl_log_secret`` appears as
    ``_ZN4bssl14ssl_log_secretEPK6ssl_st...``. Templates, substitutions and
    local entities (``_ZZ``) return None rather than a guess.
    """
    if symbol.startswith("_ZN"):
        return _last_nested_component(symbol, 3)
    if symbol.startswith("_Z"):
        name, _pos = _source_name(symbol, 2)
        return name
    return None


def _source_name(symbol: str, pos: int) -> Tuple[Optional[str], int]:
    digits_end = pos
    while digits_end < len(symbol) and symbol[digits_end].isdigit():
        digits_end += 1
    if digits_end == pos:
        return None, pos
    end = digits_end + int(symbol[pos:digits_end])
    return (symbol[digits_end:end], end) if end <= len(symbol) else (None, pos)


def _last_nested_component(symbol: str, pos: int) -> Optional[str]:
    while pos < len(symbol) and symbol[pos] in "rVK":
        pos += 1
    name = None
    while pos < len(symbol) and symbol[pos] != "E":
        name, pos = _source_name(symbol, pos)
        if name is None:
            return None
    return name if pos < len(symbol) else None


def resolve_symbol(symbols: Symbols, name: str) -> Optional[int]:
    """Address of *name*: an exact match, else the single C++ function of that name."""
    if name in symbols:
        return symbols[name][0]
    values = {value for symbol, (value, _size) in symbols.items()
              if symbol.startswith("_Z") and _mangled_function_name(symbol) == name}
    if len(values) > 1:
        logger.debug("%s is ambiguous in .gnu_debugdata (%d overloads); skipped", name, len(values))
    return values.pop() if len(values) == 1 else None


def _sha256_at(elf: ElfFile, vaddr: int, offset: int, length: int) -> Optional[str]:
    window = elf.read_vaddr(vaddr + offset, length)
    return hashlib.sha256(window).hexdigest() if window is not None else None


def _learned_functions(elf: ElfFile, symbols: Symbols, item_names: Mapping[str, str]) -> dict:
    base = elf.image_base_vaddr()
    functions = {}
    for symbol, item in item_names.items():
        value = resolve_symbol(symbols, symbol)
        if value is None:
            continue
        digest = _sha256_at(elf, value, FUNCTION_HASH_OFFSET, FUNCTION_HASH_BYTES)
        if digest is not None:
            functions[item] = {"rva": value - base, "prologue_sha256": digest}
    return functions


def _plaintext_pair(elf: ElfFile, symbols: Symbols, wanted: Iterable[str]) -> dict:
    if not set(PLAINTEXT_PAIR) <= set(wanted):
        return {}
    base = elf.image_base_vaddr()
    rvas, hashes = {}, {}
    for name in PLAINTEXT_PAIR:
        value = resolve_symbol(symbols, name)
        digest = _sha256_at(elf, value, 0, PROLOGUE_HASH_BYTES) if value is not None else None
        if digest is None:
            return {}
        rvas[name], hashes[name] = value - base, digest
    return {"rvas": rvas, "prologue_sha256": hashes}


def _key_fields(elf: ElfFile, module_name: str) -> Optional[dict]:
    build_id, arch, size = elf.gnu_build_id(), elf.frida_arch(), elf.mapped_size()
    if not build_id or not arch or size <= 0:
        logger.debug("%s: no build id, arch or loadable segments", module_name)
        return None
    return {"module": os.path.basename(module_name), "build_id": build_id, "size": size, "arch": arch}


def learned_entry_from_library(path_or_bytes, module_name: str,
                               wanted_names: WantedNames = (*DEFAULT_LEARNED_NAMES, *PLAINTEXT_PAIR)
                               ) -> Optional[dict]:
    """A validated learned-offsets entry from the library's minidebuginfo, or None.

    *wanted_names* maps symbol names to learned item names (``{"ssl_log_secret":
    "boringssl.ssl_log_secret"}``) or lists symbol names known to
    :data:`DEFAULT_LEARNED_NAMES`; ``SSL_read`` plus ``SSL_write`` become the
    plaintext pair. None without ``.gnu_debugdata`` or without any wanted symbol.
    """
    data = _read_library(path_or_bytes)
    elf = _parse_or_none(data) if data is not None else None
    if elf is None:
        return None
    symbols = minidebuginfo_symbols(data)
    key_fields = _key_fields(elf, module_name) if symbols else None
    if key_fields is None:
        return None
    wanted = list(wanted_names.keys() if isinstance(wanted_names, Mapping) else wanted_names)
    entry = dict(key_fields)
    entry.update(_plaintext_pair(elf, symbols, wanted))
    functions = _learned_functions(elf, symbols, _item_names(wanted_names))
    if functions:
        entry["functions"] = functions
    return _validated(entry)


def _validated(entry: dict) -> Optional[dict]:
    if "functions" not in entry and "rvas" not in entry:
        logger.debug("%s: no wanted symbol in .gnu_debugdata", entry["module"])
        return None
    try:
        return learned_offsets.validate_entry(entry)
    except learned_offsets.InvalidEntry as exc:
        logger.debug("%s: minidebuginfo entry rejected: %s", entry["module"], exc)
        return None


# ---- command line -------------------------------------------------------------

def _parse_args(argv) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m friTap.symbols",
        description="Learn TLS function offsets of a stripped library from its "
                    ".gnu_debugdata (MiniDebugInfo) into friTap's learned-offsets cache.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--lib", help="library path on the Android device (needs --serial)")
    source.add_argument("--local", help="library file on this host")
    parser.add_argument("--serial", help="adb serial of the device")
    parser.add_argument("--module", help="module name (default: the library's basename)")
    parser.add_argument("--cache", help="cache file (default: friTap's learned_offsets.json)")
    args = parser.parse_args(argv)
    if args.lib and not args.serial:
        parser.error("--lib needs --serial")
    return args


def _learn(args, store) -> Optional[str]:
    from .device_library import learn_from_device_library, learn_from_local_library
    if args.lib:
        module = args.module or os.path.basename(args.lib)
        return learn_from_device_library(args.serial, args.lib, module, store)
    module = args.module or os.path.basename(args.local)
    return learn_from_local_library(args.local, module, store)


def main(argv=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    args = _parse_args(argv)
    store = learned_offsets.LearnedOffsetsStore(path=args.cache)
    key = _learn(args, store)
    if key is None:
        print("no usable .gnu_debugdata symbols found; cache unchanged", file=sys.stderr)
        return 1
    print(json.dumps({"key": key, "cache": store.path}))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
