"""Minimal, bounds-checked ELF reader for host-side symbol work (stdlib only).

Reads just what the minidebuginfo fallback needs: section and program headers,
``SHT_SYMTAB`` function symbols, the GNU build-id note and the machine type.
Input comes from a device, so every offset is checked against the buffer and
header counts are capped; malformed input raises :class:`ElfError`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

ELF_MAGIC = b"\x7fELF"
ELFCLASS32, ELFCLASS64 = 1, 2
ELFDATA2LSB, ELFDATA2MSB = 1, 2
SHT_SYMTAB, SHT_NOTE = 2, 7
PT_LOAD, PT_PHDR = 1, 6
STT_FUNC = 2
SHN_UNDEF = 0
NT_GNU_BUILD_ID = 3
# Gum computes Module.base/size with the runtime page size; a 4 KiB start only
# matters when the lowest PT_LOAD is not page aligned, which linkers avoid.
PAGE_SIZE = 0x1000

_MAX_SECTIONS = 4096
_MAX_SEGMENTS = 1024
_MAX_SYMBOLS = 1 << 20
_MAX_NAME_LEN = 4096

# e_machine -> Frida's Process.arch (the learned-offsets key uses the latter).
_FRIDA_ARCH_BY_MACHINE = {3: "ia32", 8: "mips", 40: "arm", 62: "x64", 183: "arm64"}


class ElfError(ValueError):
    """The buffer is not an ELF file this reader can parse safely."""


@dataclass(frozen=True)
class Section:
    name: str
    type: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int


@dataclass(frozen=True)
class Segment:
    type: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass(frozen=True)
class _Layout:
    """struct formats for one ELF class + byte order."""
    endian: str
    is64: bool

    @property
    def header(self) -> str:
        # e_type .. e_shstrndx (after e_ident)
        return self.endian + ("HHIQQQIHHHHHH" if self.is64 else "HHIIIIIHHHHHH")

    @property
    def section(self) -> str:
        return self.endian + ("IIQQQQIIQQ" if self.is64 else "IIIIIIIIII")

    @property
    def segment(self) -> str:
        return self.endian + ("IIQQQQQQ" if self.is64 else "IIIIIIII")

    @property
    def symbol(self) -> str:
        return self.endian + ("IBBHQQ" if self.is64 else "IIIBBH")


def _unpack(fmt: str, data: bytes, offset: int) -> tuple:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise ElfError(f"truncated ELF at offset {offset:#x}")
    return struct.unpack_from(fmt, data, offset)


def _slice(data: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ElfError(f"range {offset:#x}+{size:#x} outside the file")
    return data[offset:offset + size]


def _cstring(table: bytes, offset: int) -> str:
    if not 0 <= offset < len(table):
        return ""
    end = table.find(b"\0", offset, offset + _MAX_NAME_LEN)
    raw = table[offset:end if end >= 0 else offset + _MAX_NAME_LEN]
    return raw.decode("utf-8", errors="replace")


def _layout_of(data: bytes) -> _Layout:
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise ElfError("not an ELF file")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (ELFCLASS32, ELFCLASS64) or ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        raise ElfError("unsupported ELF class or byte order")
    return _Layout("<" if ei_data == ELFDATA2LSB else ">", ei_class == ELFCLASS64)


class ElfFile:
    """Parsed headers of one ELF image held in memory."""

    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.layout = _layout_of(self.data)
        fields = _unpack(self.layout.header, self.data, 16)
        self.machine = fields[1]
        phoff, shoff = fields[4], fields[5]
        phentsize, phnum, shentsize, shnum, shstrndx = fields[8:13]
        self.segments = self._read_segments(phoff, phentsize, phnum)
        self.sections = self._read_sections(shoff, shentsize, shnum, shstrndx)

    # ---- headers -------------------------------------------------------

    def _table_offsets(self, offset: int, entsize: int, count: int, fmt: str, limit: int) -> range:
        if count == 0 or offset == 0:
            return range(0)
        if count > limit or entsize < struct.calcsize(fmt):
            raise ElfError("implausible header table")
        return range(offset, offset + count * entsize, entsize)

    def _read_segments(self, phoff: int, phentsize: int, phnum: int) -> List[Segment]:
        segments = []
        for pos in self._table_offsets(phoff, phentsize, phnum, self.layout.segment, _MAX_SEGMENTS):
            raw = _unpack(self.layout.segment, self.data, pos)
            if self.layout.is64:
                p_type, _flags, offset, vaddr, _paddr, filesz, memsz, _align = raw
            else:
                p_type, offset, vaddr, _paddr, filesz, memsz, _flags, _align = raw
            segments.append(Segment(p_type, offset, vaddr, filesz, memsz))
        return segments

    def _read_sections(self, shoff: int, shentsize: int, shnum: int, shstrndx: int) -> List[Section]:
        raw = [_unpack(self.layout.section, self.data, pos)
               for pos in self._table_offsets(shoff, shentsize, shnum, self.layout.section, _MAX_SECTIONS)]
        names = self._section_names(raw, shstrndx)
        return [Section(_cstring(names, r[0]), r[1], r[3], r[4], r[5], r[6], r[9]) for r in raw]

    def _section_names(self, raw: list, shstrndx: int) -> bytes:
        if not 0 <= shstrndx < len(raw):
            return b""
        entry = raw[shstrndx]
        try:
            return _slice(self.data, entry[4], entry[5])
        except ElfError:
            return b""

    # ---- lookups -------------------------------------------------------

    def section(self, name: str) -> Optional[Section]:
        return next((s for s in self.sections if s.name == name), None)

    def section_bytes(self, section: Section) -> bytes:
        return _slice(self.data, section.offset, section.size)

    def frida_arch(self) -> Optional[str]:
        return _FRIDA_ARCH_BY_MACHINE.get(self.machine)

    def load_segments(self) -> List[Segment]:
        return [s for s in self.segments if s.type == PT_LOAD]

    def function_symbols(self) -> Dict[str, Tuple[int, int]]:
        """``name -> (st_value, st_size)`` of defined STT_FUNC symbols in ``.symtab``."""
        symtab = next((s for s in self.sections if s.type == SHT_SYMTAB), None)
        if symtab is None or not 0 <= symtab.link < len(self.sections):
            return {}
        return self._functions_in(symtab, self.section_bytes(self.sections[symtab.link]))

    def _functions_in(self, symtab: Section, strtab: bytes) -> Dict[str, Tuple[int, int]]:
        fmt = self.layout.symbol
        entsize = symtab.entsize or struct.calcsize(fmt)
        if entsize < struct.calcsize(fmt) or symtab.size // entsize > _MAX_SYMBOLS:
            raise ElfError("implausible symbol table")
        table = self.section_bytes(symtab)
        functions = {}
        for pos in range(0, len(table) - entsize + 1, entsize):
            name, value, size, info, shndx = self._symbol_fields(table, pos)
            if (info & 0xF) == STT_FUNC and shndx != SHN_UNDEF and value:
                symbol_name = _cstring(strtab, name)
                if symbol_name:
                    functions.setdefault(symbol_name, (value, size))
        return functions

    def _symbol_fields(self, table: bytes, pos: int) -> tuple:
        raw = _unpack(self.layout.symbol, table, pos)
        if self.layout.is64:
            st_name, st_info, _other, st_shndx, st_value, st_size = raw
        else:
            st_name, st_value, st_size, st_info, _other, st_shndx = raw
        return st_name, st_value, st_size, st_info, st_shndx

    def gnu_build_id(self) -> Optional[str]:
        """Lower-case hex of the NT_GNU_BUILD_ID note, or None."""
        notes = sorted((s for s in self.sections if s.type == SHT_NOTE),
                       key=lambda s: s.name != ".note.gnu.build-id")
        for note in notes:
            build_id = self._build_id_in(self.section_bytes(note))
            if build_id:
                return build_id
        return None

    def _build_id_in(self, blob: bytes) -> Optional[str]:
        pos = 0
        while pos + 12 <= len(blob):
            namesz, descsz, n_type = _unpack(self.layout.endian + "III", blob, pos)
            name_end = pos + 12 + namesz
            desc_start = pos + 12 + _align4(namesz)
            desc_end = desc_start + descsz
            if desc_end > len(blob):
                return None
            if n_type == NT_GNU_BUILD_ID and blob[pos + 12:name_end] == b"GNU\0" and descsz:
                return blob[desc_start:desc_end].hex()
            pos = desc_start + _align4(descsz)
        return None

    # ---- runtime image (mirrors Gum's Module.base / Module.size) --------

    def image_base_vaddr(self) -> int:
        """Link-time address that Frida reports as ``Module.base``."""
        phdr = next((s for s in self.segments if s.type == PT_PHDR), None)
        if phdr is not None:
            return phdr.vaddr - phdr.offset
        first = next((s for s in self.load_segments() if s.offset == 0), None)
        if first is not None:
            return first.vaddr
        return _page_start(min((s.vaddr for s in self.load_segments()), default=0))

    def mapped_size(self) -> int:
        """Frida's ``Module.size``: page-aligned highest PT_LOAD end minus page-aligned lowest start.

        Verified on a Pixel 5 (Android 14): libhttpengine.so's last PT_LOAD ends at
        0x6215f8 and Frida reports ``Module.size`` 0x622000 (the mapping ends on a page).
        """
        loads = self.load_segments()
        if not loads:
            return 0
        lowest = min(_page_start(s.vaddr) for s in loads)
        return _page_end(max(s.vaddr + s.memsz for s in loads)) - lowest

    def read_vaddr(self, vaddr: int, length: int) -> Optional[bytes]:
        """File-backed bytes at link-time *vaddr*, or None when not wholly in one PT_LOAD."""
        for segment in self.load_segments():
            if segment.vaddr <= vaddr and vaddr + length <= segment.vaddr + segment.filesz:
                try:
                    return _slice(self.data, segment.offset + (vaddr - segment.vaddr), length)
                except ElfError:
                    return None
        return None


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _page_start(value: int) -> int:
    return value & ~(PAGE_SIZE - 1)


def _page_end(value: int) -> int:
    return _page_start(value + PAGE_SIZE - 1)


def parse_elf(data: bytes) -> ElfFile:
    """Parse *data* or raise :class:`ElfError`."""
    try:
        return ElfFile(data)
    except (struct.error, OverflowError) as exc:
        raise ElfError(str(exc)) from exc
