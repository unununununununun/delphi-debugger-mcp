"""Unit tests for the debugger: .map parsing and the expression evaluator.

The map fixture is modeled on a real dcc32 10.4 detailed map
(segment table, "Publics by Name", "Line numbers for ...").
"""

from __future__ import annotations

import ctypes
from pathlib import Path

import pytest

from delphi_mcp_server.debugger import (
    CONTEXT64,
    DebuggerError,
    DelphiMap,
    Win32Debugger,
    _addr_arg,
    _check_writable,
    _default_continue_timeout,
    EvalError,
    _EvalContext,
    evaluate_expression,
)

MAP_TEXT = """
 Start         Length     Name                   Class
 0001:00401000 000092D4H .text                   CODE
 0002:0040B000 00000164H .itext                  ICODE
 0003:0040C000 0000083CH .data                   DATA

Detailed map of segments

 0001:00008EAC 00000428 C=CODE     S=.text    G=(none)   M=DbgTarget ACBP=A9
 0002:000000E8 0000007C C=ICODE    S=.itext   G=(none)   M=DbgTarget ACBP=A9

  Address             Publics by Name

 0002:000000E8       DbgTarget.DbgTarget
 0001:00008EAC       DbgTarget.Finalization
 0001:00005AD4       System.@StartExe
 0004:00000028       System.MainInstance

Line numbers for DbgTarget(DbgTarget.dpr) segment .itext

     9 0002:000000E8    10 0002:00000101    11 0002:00000103    12 0002:00000108
    11 0002:0000010B    13 0002:00000110    14 0002:00000130    15 0002:0000013F

Bound resource files

C:\\tmp\\dtf71F6.tmp


Program entry point at 0002:000000E8
"""


@pytest.fixture()
def parsed_map(tmp_path: Path) -> DelphiMap:
    path = tmp_path / "DbgTarget.map"
    path.write_text(MAP_TEXT)
    return DelphiMap.parse(path)


def test_map_segments(parsed_map: DelphiMap):
    assert parsed_map.segments[1].pref_addr == 0x401000
    assert parsed_map.segments[1].name == ".text"
    assert parsed_map.segments[2].pref_addr == 0x40B000
    assert parsed_map.segments[2].name == ".itext"


def test_map_publics_and_symbol_resolution(parsed_map: DelphiMap):
    # Image preferred base 0x400000, runtime base shifted to 0x500000 (ASLR).
    addr = parsed_map.resolve_symbol(
        "DbgTarget.DbgTarget", module_base=0x500000, image_base_pref=0x400000
    )
    # seg2 pref 0x40B000 + off 0xE8 - pref base 0x400000 + runtime 0x500000
    assert addr == 0x50B0E8
    # Case-insensitive and unique-suffix forms.
    assert parsed_map.resolve_symbol("system.@startexe", 0x400000, 0x400000) == 0x401000 + 0x5AD4
    assert parsed_map.resolve_symbol("Finalization", 0x400000, 0x400000) == 0x401000 + 0x8EAC
    # Truncated "..." names and unknown symbols are not resolved.
    assert parsed_map.resolve_symbol("No.Such.Symbol", 0x400000, 0x400000) is None


def test_map_line_resolution(parsed_map: DelphiMap):
    addr = parsed_map.resolve_line(
        "DbgTarget.dpr", 10, module_base=0x400000, image_base_pref=0x400000
    )
    assert addr == 0x40B000 + 0x101
    # Full path input matches by basename.
    addr2 = parsed_map.resolve_line(
        r"C:\proj\DbgTarget.dpr", 12, module_base=0x400000, image_base_pref=0x400000
    )
    assert addr2 == 0x40B000 + 0x108
    # Line 11 has two entries (loop head/back-edge): lowest address wins.
    addr11 = parsed_map.resolve_line(
        "DbgTarget.dpr", 11, module_base=0x400000, image_base_pref=0x400000
    )
    assert addr11 == 0x40B000 + 0x103
    assert parsed_map.resolve_line("DbgTarget.dpr", 99, 0x400000, 0x400000) is None


def test_map_reverse_line_lookup(parsed_map: DelphiMap):
    # Address of line 12 entry.
    at12 = 0x40B000 + 0x108
    assert parsed_map.lookup_line(at12, 0x400000, 0x400000) == ("dbgtarget.dpr", 12)
    # Address just before the line-12 entry belongs to line 11 (0x103).
    assert parsed_map.lookup_line(at12 - 1, 0x400000, 0x400000) == ("dbgtarget.dpr", 11)
    # ASLR-shifted runtime base still resolves.
    assert parsed_map.lookup_line(at12 + 0x100000, 0x500000, 0x400000) == (
        "dbgtarget.dpr",
        12,
    )


# ---------------------------------------------------------------------------
# Expression evaluator (stub engine: registers + flat memory dict)
# ---------------------------------------------------------------------------

class StubEngine:
    MEM = {
        0x1000: bytes.fromhex("EFBEADDE00000000"),  # dword[0x1000] = 0xDEADBEEF
        0x2000: bytes.fromhex("34127856"),
        0x401100: bytes.fromhex("AABBCCDD"),
    }

    def registers(self, tid: int) -> dict[str, int]:
        return {"eax": 5, "ebx": 2, "eip": 0x401000, "esp": 0x1000, "ebp": 0x2000}

    def resolve_symbol(self, name: str) -> int | None:
        return {"MyFunc": 0x401100}.get(name)

    def resolve_tds_var(self, name: str, tid: int) -> int | None:
        return None

    def resolve_tds_global_addr(self, name: str) -> int | None:
        return None

    def read_int(self, addr: int, size: int) -> int:
        data = self.MEM.get(addr)
        if data is None or len(data) < size:
            raise AssertionError(f"stub read out of range: 0x{addr:X}/{size}")
        return int.from_bytes(data[:size], "little")


def eval_stub(expr: str) -> int:
    ctx = _EvalContext(StubEngine(), tid=1)  # type: ignore[arg-type]
    return evaluate_expression(expr, ctx, ptr_size=4)


def test_eval_arithmetic_and_precedence():
    assert eval_stub("1+2*3") == 7
    assert eval_stub("(1+2)*3") == 9
    assert eval_stub("10-4-3") == 3
    assert eval_stub("0x10+0b101") == 21
    assert eval_stub("eax+ebx*2") == 9
    assert eval_stub("1<<4|3") == 19
    assert eval_stub("-eax") == -5


def test_eval_comparisons_and_logic():
    assert eval_stub("eax==5") == 1
    assert eval_stub("eax!=5") == 0
    assert eval_stub("eax>ebx && ebx<3") == 1
    assert eval_stub("!(eax==5)") == 0
    assert eval_stub("eax>=5 && eax<=5") == 1


def test_eval_memory_reads():
    assert eval_stub("dword[esp]") == 0xDEADBEEF
    assert eval_stub("word[esp]") == 0xBEEF
    assert eval_stub("byte[esp]") == 0xEF
    assert eval_stub("*esp") == 0xDEADBEEF  # ptr-size deref on Win32 target
    assert eval_stub("dword[ebp]") == 0x56781234
    assert eval_stub("dword[esp]+1") == 0xDEADBEF0


def test_eval_symbols():
    assert eval_stub("MyFunc") == 0x401100
    assert eval_stub("MyFunc+0x10") == 0x401110
    assert eval_stub("&MyFunc") == 0x401100
    assert eval_stub("dword[MyFunc]") == 0xDDCCBBAA


def test_eval_errors():
    with pytest.raises(EvalError):
        eval_stub("NoSuchSymbol")
    with pytest.raises(EvalError):
        eval_stub("qqq999")
    with pytest.raises(EvalError):
        eval_stub("1/0")
    with pytest.raises(EvalError):
        eval_stub("1+")
    with pytest.raises(EvalError):
        eval_stub("eax ebx")


# Real 10.3 maps have no public for the program main block in .itext.
MAP_NO_MAIN_PUBLIC = MAP_TEXT.replace(" 0002:000000E8       DbgTarget.DbgTarget\n", "")


def test_nearest_public_main_block(tmp_path: Path):
    path = tmp_path / "DbgTarget.map"
    path.write_text(MAP_NO_MAIN_PUBLIC)
    m = DelphiMap.parse(path)
    base = 0x400000
    # Main block must not borrow the closest .text public (Finalization).
    assert m.nearest_public(0x40B000 + 0x110, base, base) == "DbgTarget.<main>"
    assert m.module_at(0x40B000 + 0x110) == "DbgTarget"
    # A unit's own public still wins inside its range.
    assert m.nearest_public(0x401000 + 0x8EAC + 4, base, base) == "DbgTarget.Finalization"


def test_lookup_line_bisect_matches_entries(parsed_map: DelphiMap):
    hit = parsed_map.lookup_line(0x40B000 + 0x109, 0x400000, 0x400000)
    assert hit is not None and hit[1] == 12, hit


def test_addr_arg_accepts_hex_strings():
    # Tool outputs print addresses as hex strings; inputs must accept them.
    assert _addr_arg(None) is None
    assert _addr_arg(0x401000) == 0x401000
    assert _addr_arg("0x1c46ab0") == 0x1C46AB0
    assert _addr_arg("4198400") == 4198400
    with pytest.raises(DebuggerError):
        _addr_arg("main+4")


def test_context64_layout():
    # Offsets from winnt.h; SegGs was missing before.
    assert CONTEXT64.SegGs.offset == 0x40
    assert CONTEXT64.SegSs.offset == 0x42
    assert CONTEXT64.EFlags.offset == 0x44
    assert CONTEXT64.Rip.offset == 0xF8
    assert ctypes.sizeof(CONTEXT64) == 1232


def test_readonly_guard(monkeypatch):
    monkeypatch.delenv("DELPHI_MCP_READONLY", raising=False)
    _check_writable("debug_write_memory")  # enabled by default
    monkeypatch.setenv("DELPHI_MCP_READONLY", "1")
    with pytest.raises(DebuggerError, match="DELPHI_MCP_READONLY"):
        _check_writable("debug_write_memory")


def test_continue_timeout_default(monkeypatch):
    monkeypatch.delenv("DELPHI_CONTINUE_TIMEOUT", raising=False)
    assert _default_continue_timeout() == 30.0
    monkeypatch.setenv("DELPHI_CONTINUE_TIMEOUT", "5")
    assert _default_continue_timeout() == 5.0
    monkeypatch.setenv("DELPHI_CONTINUE_TIMEOUT", "bogus")
    assert _default_continue_timeout() == 30.0


def _fake_x64_engine(tmp_path: Path, regs: dict, mem: dict, code: bytes):
    eng = Win32Debugger(project_dir_resolver=lambda: tmp_path)
    eng.target32 = False
    eng.current_tid = 1
    eng._require_session = lambda: None
    eng.registers = lambda tid=None: regs
    eng._annotate = lambda addr: {"address": hex(addr)}
    eng._find_main_module = lambda: None

    def read_int(addr, size):
        if addr not in mem:
            raise DebuggerError("unmapped")
        return mem[addr]

    eng.read_int = read_int
    eng.read_memory_bytes = lambda addr, size: code[:size]
    return eng


def test_win64_stack_uses_full_rbp(tmp_path: Path):
    # Frame pointers above 4 GB: the old 'ebp' alias truncated them.
    rbp = 0x1_0000_1000
    regs = {"rip": 0x140001010, "rsp": 0x1_0000_0F00, "rbp": rbp}
    mem = {rbp: rbp + 0x100, rbp + 8: 0x140002020,
           rbp + 0x100: 0, rbp + 0x108: 0x140003030}
    eng = _fake_x64_engine(tmp_path, regs, mem, b"\x90\x90\x90\x90")
    frames = [f["address"] for f in eng.stack_frames()["frames"]]
    assert frames[:3] == ["0x140001010", "0x140002020", "0x140003030"], frames


def test_win64_stack_at_proc_entry(tmp_path: Path):
    # Stopped on 'push rbp': the return address is at [rsp].
    rsp = 0x1_0000_0F00
    regs = {"rip": 0x140001000, "rsp": rsp, "rbp": 0}
    mem = {rsp: 0x140002222}
    eng = _fake_x64_engine(tmp_path, regs, mem, b"\x55\x48\x8b\xec")
    frames = [f["address"] for f in eng.stack_frames()["frames"]]
    assert frames[:2] == ["0x140001000", "0x140002222"], frames


def test_x64_register_dict_segments(tmp_path: Path):
    eng = Win32Debugger(project_dir_resolver=lambda: tmp_path)
    eng.target32 = False
    ctx = CONTEXT64()
    ctx.SegGs, ctx.SegSs, ctx.SegFs = 0x2B, 0x2D, 0x53
    regs = eng._ctx_register_dict(ctx)
    assert (regs["gs"], regs["ss"], regs["fs"]) == (0x2B, 0x2D, 0x53)
