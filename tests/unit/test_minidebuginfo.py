"""Tests for friTap.symbols: the .gnu_debugdata (MiniDebugInfo) symbol fallback.

The fixtures are hand-assembled ELF64 LE images (no compiler needed): an outer
library with a GNU build-id note, two PT_LOADs (the second maps .text at a
vaddr different from its file offset) and an xz ``.gnu_debugdata`` section
holding a mini ELF whose ``.symtab`` names the TLS functions.
"""

import hashlib
import json
import lzma
import os
import struct
import subprocess
from unittest import mock

import pytest

from friTap import learned_offsets
from friTap.symbols import (
    DebugDataError,
    arch_of,
    build_id_of,
    decompress_debugdata,
    device_library,
    learned_entry_from_library,
    minidebuginfo,
    minidebuginfo_symbols,
    read_gnu_debugdata,
    symbols_from_elf,
)
from friTap.symbols.elf_reader import ElfError, parse_elf

EM_AARCH64 = 183
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOTE = 1, 2, 3, 7
PT_LOAD = 1
STT_OBJECT, STT_FUNC = 1, 2
BUILD_ID = bytes(range(0xA0, 0xB4))  # 20 bytes, like ld's sha1 build ids
TEXT = bytes(range(256)) * 2
TEXT_VADDR_BIAS = 0x10000
BSS_EXTRA = 0x2000
FUNCS = {"ssl_log_secret": 0x40, "SSL_read": 0x100, "SSL_write": 0x180}


# ---- ELF assembly ----------------------------------------------------------

def _align(value, to=16):
    return (value + to - 1) & ~(to - 1)


def _strtab(names):
    table, offsets = b"\0", {}
    for name in names:
        offsets[name] = len(table)
        table += name.encode() + b"\0"
    return table, offsets


def _elf64(sections, make_segments=lambda offsets: [], machine=EM_AARCH64):
    """sections: dicts with name/type/data and optional addr/link/entsize (link = 1-based index)."""
    phnum = len(make_segments({s["name"]: 0 for s in sections}))
    pos, offsets = 64 + 56 * phnum, {}
    for section in sections:
        pos = _align(pos)
        offsets[section["name"]] = pos
        pos += len(section["data"])
    shstrtab, name_offsets = _strtab([s["name"] for s in sections] + [".shstrtab"])
    shstrtab_offset = pos
    shoff = _align(shstrtab_offset + len(shstrtab), 8)
    shnum = len(sections) + 2
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 64 if phnum else 0, shoff,
                          0, 64, 56, phnum, 64, shnum, shnum - 1)
    out = bytearray(header)
    for p_type, offset, vaddr, filesz, memsz in make_segments(offsets):
        out += struct.pack("<IIQQQQQQ", p_type, 5, offset, vaddr, vaddr, filesz, memsz, 0x1000)
    for section in sections:
        out += bytes(offsets[section["name"]] - len(out)) + section["data"]
    out += shstrtab + bytes(shoff - shstrtab_offset - len(shstrtab))
    out += bytes(64)
    for section in sections:
        out += struct.pack("<IIQQQQIIQQ", name_offsets[section["name"]], section["type"], 0,
                           section.get("addr", 0), offsets[section["name"]], len(section["data"]),
                           section.get("link", 0), 0, 1, section.get("entsize", 0))
    out += struct.pack("<IIQQQQIIQQ", name_offsets[".shstrtab"], SHT_STRTAB, 0, 0,
                       shstrtab_offset, len(shstrtab), 0, 0, 1, 0)
    return bytes(out)


def _symtab(symbols):
    """symbols: (name, value, size, type, shndx). Returns (.symtab, .strtab) sections."""
    strtab, offsets = _strtab([s[0] for s in symbols])
    table = bytes(24)
    for name, value, size, sym_type, shndx in symbols:
        table += struct.pack("<IBBHQQ", offsets[name], (1 << 4) | sym_type, 0, shndx, value, size)
    return ({"name": ".symtab", "type": SHT_SYMTAB, "data": table, "link": 2, "entsize": 24},
            {"name": ".strtab", "type": SHT_STRTAB, "data": strtab})


def _text_vaddr_of(text_offset):
    return text_offset + TEXT_VADDR_BIAS


def _mini_elf(text_vaddr, funcs=FUNCS):
    symbols = [(name, text_vaddr + off, 0x40, STT_FUNC, 1) for name, off in funcs.items()]
    symbols += [("some_table", text_vaddr + 0x10, 8, STT_OBJECT, 1),
                ("imported_fn", 0, 0, STT_FUNC, 0)]
    return _elf64(list(_symtab(symbols)))


def _build_id_note(build_id=BUILD_ID):
    return struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id


def _outer_sections(debugdata):
    sections = [{"name": ".note.gnu.build-id", "type": SHT_NOTE, "data": _build_id_note()},
                {"name": ".text", "type": SHT_PROGBITS, "data": TEXT}]
    if debugdata is not None:
        sections.append({"name": ".gnu_debugdata", "type": SHT_PROGBITS, "data": debugdata})
    return sections


def _outer_segments(offsets):
    text_offset = offsets[".text"]
    return [(PT_LOAD, 0, 0, text_offset, text_offset),
            (PT_LOAD, text_offset, _text_vaddr_of(text_offset), len(TEXT), len(TEXT) + BSS_EXTRA)]


def _text_offset():
    """File offset of .text in the outer fixture (independent of .gnu_debugdata)."""
    probe = _elf64(_outer_sections(None), _outer_segments)
    elf = parse_elf(probe)
    return elf.section(".text").offset


def _outer_library(debugdata=b"__auto__", funcs=FUNCS):
    if debugdata == b"__auto__":
        mini = _mini_elf(_text_vaddr_of(_text_offset()), funcs)
        debugdata = lzma.compress(mini, format=lzma.FORMAT_XZ)
    sections = _outer_sections(debugdata)
    for section in sections:
        if section["name"] == ".text":
            section["addr"] = _text_vaddr_of(_text_offset())
    return _elf64(sections, _outer_segments)


def _expected_rva(symbol):
    return _text_vaddr_of(_text_offset()) + FUNCS[symbol]


def _sha(start, length=32):
    return hashlib.sha256(TEXT[start:start + length]).hexdigest()


@pytest.fixture
def library():
    return _outer_library()


# ---- ELF reader --------------------------------------------------------------

def test_parse_elf_rejects_non_elf():
    with pytest.raises(ElfError):
        parse_elf(b"not an elf at all")


def test_parse_elf_rejects_truncated_section_table(library):
    with pytest.raises(ElfError):
        parse_elf(library[:-20])


def test_mapped_size_and_base_follow_gum(library):
    elf = parse_elf(library)
    assert elf.image_base_vaddr() == 0
    end = _text_vaddr_of(_text_offset()) + len(TEXT) + BSS_EXTRA
    assert elf.mapped_size() == (end + 0xFFF) & ~0xFFF


def test_mapped_size_rounds_the_end_up_to_a_page():
    # Pixel 5 libhttpengine.so: last PT_LOAD ends at 0x6215f8, Frida's Module.size is 0x622000.
    from friTap.symbols.elf_reader import _page_end
    assert _page_end(0x6215F8) == 0x622000
    assert _page_end(0x622000) == 0x622000


def test_read_vaddr_maps_through_pt_load(library):
    elf = parse_elf(library)
    vaddr = _text_vaddr_of(_text_offset())
    assert elf.read_vaddr(vaddr + 0x40, 4) == TEXT[0x40:0x44]
    assert elf.read_vaddr(vaddr + len(TEXT) - 2, 4) is None  # crosses into .bss


# ---- section, decompression, symbols -----------------------------------------

def test_read_gnu_debugdata_returns_compressed_section(library):
    blob = read_gnu_debugdata(library)
    assert blob is not None and blob.startswith(b"\xfd7zXZ\x00")


def test_read_gnu_debugdata_none_without_section():
    assert read_gnu_debugdata(_outer_library(debugdata=None)) is None
    assert read_gnu_debugdata(b"garbage") is None


def test_decompress_debugdata_round_trip():
    assert decompress_debugdata(lzma.compress(b"mini elf", format=lzma.FORMAT_XZ)) == b"mini elf"


def test_decompress_debugdata_enforces_cap():
    blob = lzma.compress(bytes(4096), format=lzma.FORMAT_XZ)
    with pytest.raises(DebugDataError, match="beyond"):
        decompress_debugdata(blob, max_bytes=1024)


def test_decompress_debugdata_rejects_corrupt_and_truncated():
    blob = lzma.compress(bytes(range(256)) * 64, format=lzma.FORMAT_XZ)
    with pytest.raises(DebugDataError):
        decompress_debugdata(b"\xfd7zXZ\x00" + b"\x13" * 64)
    with pytest.raises(DebugDataError):
        decompress_debugdata(blob[:len(blob) // 2])


def test_symbols_from_elf_keeps_defined_functions_only():
    symbols = symbols_from_elf(_mini_elf(0x20000))
    assert symbols == {name: (0x20000 + off, 0x40) for name, off in FUNCS.items()}


def test_symbols_from_elf_empty_for_garbage_or_no_symtab():
    assert symbols_from_elf(b"\x7fELF") == {}
    assert symbols_from_elf(_outer_library(debugdata=None)) == {}


def test_minidebuginfo_symbols_reads_embedded_symtab(library):
    assert set(minidebuginfo_symbols(library)) == set(FUNCS)


def test_build_id_and_arch(library):
    assert build_id_of(library) == BUILD_ID.hex()
    assert arch_of(library) == "arm64"
    assert build_id_of(b"junk") is None and arch_of(b"junk") is None


def test_arch_of_elf32_arm():
    header = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    header += struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, 0, 0, 0, 52, 32, 0, 40, 0, 0)
    assert arch_of(header) == "arm"


# ---- learned entry -------------------------------------------------------------

def test_entry_validates_and_matches_agent_hash_windows(library):
    entry = learned_entry_from_library(library, "/apex/com.android.conscrypt/lib64/libssl.so")
    assert entry == learned_offsets.validate_entry(entry)
    assert entry["module"] == "libssl.so"
    assert entry["build_id"] == BUILD_ID.hex() and entry["arch"] == "arm64"
    assert entry["size"] == parse_elf(library).mapped_size()
    secret = entry["functions"]["boringssl.ssl_log_secret"]
    assert secret == {"rva": _expected_rva("ssl_log_secret"), "prologue_sha256": _sha(0x40 + 32)}
    assert entry["rvas"] == {"SSL_read": _expected_rva("SSL_read"), "SSL_write": _expected_rva("SSL_write")}
    assert entry["prologue_sha256"] == {"SSL_read": _sha(0x100), "SSL_write": _sha(0x180)}


def test_entry_from_path(tmp_path, library):
    path = tmp_path / "libhttpengine.so"
    path.write_bytes(library)
    entry = learned_entry_from_library(str(path), "libhttpengine.so")
    assert entry is not None and "boringssl.ssl_log_secret" in entry["functions"]


def test_entry_with_explicit_mapping_only(library):
    entry = learned_entry_from_library(library, "libssl.so", {"SSL_read": "boringssl.SSL_read"})
    assert set(entry["functions"]) == {"boringssl.SSL_read"}
    assert "rvas" not in entry


def test_entry_pair_needs_both_functions():
    lib = _outer_library(funcs={"ssl_log_secret": 0x40, "SSL_read": 0x100})
    entry = learned_entry_from_library(lib, "libssl.so")
    assert "rvas" not in entry and "boringssl.ssl_log_secret" in entry["functions"]


def test_entry_none_without_debugdata():
    assert learned_entry_from_library(_outer_library(debugdata=None), "libssl.so") is None


def test_entry_none_for_corrupt_xz():
    assert learned_entry_from_library(_outer_library(debugdata=b"\xfd7zXZ\x00broken"), "libssl.so") is None


def test_entry_none_when_no_wanted_name(library):
    assert learned_entry_from_library(library, "libssl.so", ["SSL_CTX_new"]) is None
    assert learned_entry_from_library(_outer_library(funcs={"other_fn": 0x40}), "libssl.so") is None


def test_entry_none_for_missing_file(tmp_path):
    assert learned_entry_from_library(str(tmp_path / "missing.so"), "missing.so") is None


# ---- adb pull + cache merge ------------------------------------------------------

class _FakeAdb:
    def __init__(self, payload, size=None, pull_rc=0):
        self.payload, self.size, self.pull_rc = payload, size, pull_rc
        self.calls, self.pulled_to = [], None

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        if "stat" in argv:
            size = len(self.payload) if self.size is None else self.size
            return subprocess.CompletedProcess(argv, 0, f"{size}\n", "")
        self.pulled_to = argv[-1]
        if self.pull_rc == 0:
            with open(argv[-1], "wb") as fh:
                fh.write(self.payload)
        return subprocess.CompletedProcess(argv, self.pull_rc, "", "adb: error")


def _store(tmp_path):
    return learned_offsets.LearnedOffsetsStore(path=str(tmp_path / "learned_offsets.json"))


def test_learn_from_device_library_pulls_and_saves(tmp_path, library):
    adb = _FakeAdb(library)
    store = _store(tmp_path)
    with mock.patch.object(device_library, "run_adb", adb):
        key = device_library.learn_from_device_library("emulator-5556", "/apex/x/lib64/libssl.so",
                                                       "libssl.so", store)
    assert key == learned_offsets.make_key(BUILD_ID.hex(), parse_elf(library).mapped_size(), "arm64")
    assert adb.calls[-1][:4] == ["adb", "-s", "emulator-5556", "pull"]
    assert not os.path.exists(adb.pulled_to)  # temp dir cleaned up
    saved = json.loads((tmp_path / "learned_offsets.json").read_text())
    assert "boringssl.ssl_log_secret" in saved["entries"][key]["functions"]


def test_learn_from_device_library_merges_with_existing_entry(tmp_path, library):
    store = _store(tmp_path)
    entry = learned_entry_from_library(library, "libssl.so")
    store.record({**{k: entry[k] for k in ("module", "build_id", "size", "arch")},
                  "layout": {"boringssl.ctx_keylog_off": 0x150}})
    with mock.patch.object(device_library, "run_adb", _FakeAdb(library)):
        key = device_library.learn_from_device_library("s", "/system/lib64/libssl.so", "libssl.so", store)
    agent_view = store.entries_for_agent()[key]
    assert agent_view["layout"] == {"boringssl.ctx_keylog_off": 0x150}
    assert "boringssl.ssl_log_secret" in agent_view["functions"]


def test_pull_refuses_oversized_library(tmp_path, library):
    adb = _FakeAdb(library, size=minidebuginfo.MAX_LIBRARY_BYTES + 1)
    with mock.patch.object(device_library, "run_adb", adb):
        assert device_library.learn_from_device_library("s", "/x/libssl.so", "libssl.so", _store(tmp_path)) is None
    assert not any("pull" in call for call in adb.calls)


def test_pull_failure_returns_none(tmp_path, library):
    with mock.patch.object(device_library, "run_adb", _FakeAdb(library, pull_rc=1)):
        assert device_library.learn_from_device_library("s", "/x/libssl.so", "libssl.so", _store(tmp_path)) is None
    assert not (tmp_path / "learned_offsets.json").exists()


def test_pull_adb_exception_returns_none(tmp_path):
    with mock.patch.object(device_library, "run_adb", side_effect=OSError("no adb")):
        assert device_library.pull_library("s", "/x/libssl.so", str(tmp_path)) is None


def test_device_library_without_debugdata_leaves_cache_untouched(tmp_path):
    with mock.patch.object(device_library, "run_adb", _FakeAdb(_outer_library(debugdata=None))):
        assert device_library.learn_from_device_library("s", "/x/libssl.so", "libssl.so", _store(tmp_path)) is None
    assert not (tmp_path / "learned_offsets.json").exists()


# ---- command line --------------------------------------------------------------------

def test_main_local_writes_cache(tmp_path, library, capsys):
    lib = tmp_path / "libssl.so"
    lib.write_bytes(library)
    cache = tmp_path / "cache.json"
    assert minidebuginfo.main(["--local", str(lib), "--cache", str(cache)]) == 0
    assert json.loads(capsys.readouterr().out)["cache"] == str(cache)
    assert cache.exists()


def test_main_returns_1_without_symbols(tmp_path):
    lib = tmp_path / "libssl.so"
    lib.write_bytes(_outer_library(debugdata=None))
    assert minidebuginfo.main(["--local", str(lib), "--cache", str(tmp_path / "c.json")]) == 1


def test_main_lib_requires_serial():
    with pytest.raises(SystemExit):
        minidebuginfo.main(["--lib", "/system/lib64/libssl.so"])


# ---- C++ (Itanium-mangled) names -----------------------------------------------------

MANGLED_LOG_SECRET = "_ZN4bssl14ssl_log_secretEPK6ssl_stPKcNS_4SpanIKhLm18446744073709551615EEE"


def test_resolve_symbol_prefers_exact_then_unique_mangled():
    symbols = {MANGLED_LOG_SECRET: (0x1000, 4), "SSL_read": (0x2000, 4)}
    assert minidebuginfo.resolve_symbol(symbols, "ssl_log_secret") == 0x1000
    assert minidebuginfo.resolve_symbol(symbols, "SSL_read") == 0x2000
    assert minidebuginfo.resolve_symbol({"_Z14ssl_log_secretv": (0x30, 1)}, "ssl_log_secret") == 0x30


def test_resolve_symbol_skips_overloads_and_non_final_components():
    overloads = {"_ZN4bssl14ssl_log_secretEv": (0x10, 1), "_ZN4bssl14ssl_log_secretEi": (0x20, 1)}
    assert minidebuginfo.resolve_symbol(overloads, "ssl_log_secret") is None
    nested = {"_ZN14ssl_log_secret6helperEv": (0x10, 1), "_ZZN4bssl14ssl_log_secretEvE1x": (0x20, 1)}
    assert minidebuginfo.resolve_symbol(nested, "ssl_log_secret") is None
    assert minidebuginfo.resolve_symbol({"_ZN4bssl99brokenE": (1, 1)}, "brokenE") is None


def test_entry_learns_mangled_ssl_log_secret():
    lib = _outer_library(funcs={MANGLED_LOG_SECRET: 0x40})
    entry = learned_entry_from_library(lib, "libssl.so")
    assert entry["functions"]["boringssl.ssl_log_secret"]["prologue_sha256"] == _sha(0x40 + 32)
