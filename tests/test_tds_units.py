"""Unit tests for the TDS parser.

Builds a small probe program with dcc32 -VT (debug info in .tds)
and checks names, globals, procedures and locals decoding.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from delphi_mcp_server.tds import TdsFile

DCC32 = Path(
    r"C:\Program Files (x86)\Embarcadero\Studio\20.0\bin\dcc32.exe"
)

PROBE_SRC = r"""
program ProbeTdsTest;

{$APPTYPE CONSOLE}

type
  TZZMode = (zzmNone, zzmRun, zzmStop);

  TZZRec = record
    ZZRecInt: Integer;
    ZZRecPtr: Pointer;
  end;

  TZZClass = class
    ZZFieldInt: Integer;
    ZZFieldStr: string;
    class var ZZClassVar: Integer;
    procedure ZZMethod(AZZParam: Integer; AZZStr: string);
  end;

  TZZBig = class
    FZZBuf: array[0..99] of Byte;
    FZZAfter: Integer;
  end;

  TZZDerived = class(TZZBig)
    FZZDerived: Integer;
  end;

  TZZLogProc = procedure(const S: string) of object;
  TZZStopFunc = function: Boolean of object;

  TZZEvClass = class
    FZZConn: Pointer;
    FZZLog: TZZLogProc;
    FZZStop: TZZStopFunc;
    FZZFlag: Boolean;
    FZZFlag2: Boolean;
    FZZId: Int64;
    procedure ZZEvMethod;
    property ZZFlagProp: Boolean read FZZFlag;
  end;

var
  ZZGlobalInt: Integer;
  ZZGlobalStr: string;
  ZZGlobalObj: TZZClass;
  ZZGlobalRec: TZZRec;
  ZZGlobalEnum: TZZMode;
  QQGlobalEv: TZZEvClass;
  QQGlobalDerived: TZZDerived;

procedure TZZEvClass.ZZEvMethod;
begin
  FZZFlag := not FZZFlag2;
end;

procedure TZZClass.ZZMethod(AZZParam: Integer; AZZStr: string);
var
  ZZLocalInt: Integer;
  ZZLocalPtr: Pointer;
begin
  ZZLocalInt := AZZParam + ZZFieldInt;
  ZZLocalPtr := Self;
  ZZGlobalInt := ZZLocalInt + Length(AZZStr);
  if ZZGlobalObj = Self then
    ZZGlobalInt := ZZGlobalInt + Ord(ZZGlobalEnum);
  if ZZLocalPtr = nil then
    ZZGlobalInt := -1;
end;

{$O-}
procedure QQProc5(AQ1, AQ2, AQ3, AQ4, AQ5: Integer);
var
  QL1: Integer;
  QL2: Pointer;
begin
  QL1 := AQ1 + AQ4 + AQ5;
  QL2 := nil;
  ZZGlobalInt := QL1 + AQ2 + AQ3;
  if QL2 = nil then
    ZZGlobalInt := -1;
end;

{$O-}
function Sum3(A, B, C, D, E: Integer): Integer;
begin
  Result := A + B + C + D + E;
end;

begin
  ZZGlobalInt := 42;
  ZZGlobalStr := 'probe';
  ZZGlobalObj := TZZClass.Create;
  ZZGlobalObj.ZZFieldInt := ZZGlobalInt;
  ZZGlobalObj.ZZMethod(ZZGlobalInt, ZZGlobalStr);
  ZZGlobalRec.ZZRecInt := 7;
  QQProc5(1, 2, 3, 4, 5);
  QQGlobalDerived := TZZDerived.Create;
  QQGlobalDerived.FZZDerived := 1;
  QQGlobalEv := TZZEvClass.Create;
  QQGlobalEv.ZZEvMethod;
  ZZGlobalInt := Sum3(1, 2, 3, 4, 5);
end.
"""


@pytest.fixture(scope="module")
def tds(tmp_path_factory):
    if not DCC32.exists():
        pytest.skip("dcc32 not found")
    work = tmp_path_factory.mktemp("tdsprobe")
    src = work / "ProbeTdsTest.dpr"
    src.write_text(PROBE_SRC, encoding="utf-8")
    proc = subprocess.run(
        [str(DCC32), "-$D+", "-GD", "-M", "-VT", str(src)],
        cwd=work, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    tds_path = work / "ProbeTdsTest.tds"
    assert tds_path.exists()
    return TdsFile.parse(tds_path.read_bytes())


def test_names_blob(tds):
    assert len(tds.names) > 100
    assert "_ZZGlobalInt" in tds.names
    assert "AZZParam" in tds.names
    assert "ZZFieldInt" in tds.names


def test_globals(tds):
    found = {s.name: s for s in tds.globals_named("ZZGlobal")}
    assert set(found) == {
        "_ZZGlobalInt", "_ZZGlobalStr", "_ZZGlobalObj",
        "_ZZGlobalRec", "_ZZGlobalEnum",
    }
    for sym in found.values():
        assert sym.kind == "global"
        assert sym.seg == 4  # .bss segment in this probe
        assert sym.offset > 0
    # Declaration order in .bss: Int, Str, Obj, Rec, Enum.
    offs = [found[n].offset for n in (
        "_ZZGlobalInt", "_ZZGlobalStr", "_ZZGlobalObj",
        "_ZZGlobalRec", "_ZZGlobalEnum")]
    assert offs == sorted(offs)


def test_method_vars(tds):
    for stream in tds.streams:
        for sym in stream:
            if sym.kind == "proc" and "ZZMethod" in sym.name:
                vars_ = {v.name: v for v in tds.proc_vars(stream, sym)}
                assert "Self" in vars_
                assert vars_["AZZStr"].kind == "stackvar"
                assert vars_["AZZStr"].ebp_offset == -4
                assert vars_["AZZParam"].kind == "regvar"
                assert vars_["ZZLocalInt"].kind == "regvar"
                # Register codes from trailing scope records:
                # Self is always EBX (20) in register convention.
                assert vars_["Self"].reg_code == 20
                assert vars_["AZZParam"].reg_code != 0
                assert vars_["ZZLocalInt"].reg_code != 0
                return
    raise AssertionError("ZZMethod proc record not found")


def test_stack_params(tds):
    for stream in tds.streams:
        for sym in stream:
            if sym.kind == "proc" and "QQProc5" in sym.name:
                vars_ = {v.name: v for v in tds.proc_vars(stream, sym)}
                assert vars_["AQ4"].ebp_offset == 12  # first stack param
                assert vars_["AQ5"].ebp_offset == 8   # second stack param
                assert vars_["QL1"].ebp_offset < 0
                assert vars_["QL2"].ebp_offset < vars_["QL1"].ebp_offset
                return
    raise AssertionError("QQProc5 proc record not found")


def test_record_type_offsets(tds):
    trec = tds.types_by_name.get("TZZRec")
    assert trec is not None
    members = {m.name: m for m in trec.members}
    assert members["ZZRecInt"].offset == 0
    assert members["ZZRecPtr"].offset == 4


def test_procs_sane(tds):
    # Extended (48-byte) proc records must yield real identities,
    # never addr=0 garbage proc symbols.
    procs = [s for s in tds.symbols if s.kind == "proc"]
    assert procs
    assert all(s.offset > 0 and 1 <= s.seg <= 32 for s in procs)


def test_map_lines_seen(tmp_path):
    # A file appearing in two line groups: blank line right after the
    # second header must not end the section (regression: entries
    # were dropped because the dict already had entries from group 1).
    from delphi_mcp_server.debugger import DelphiMap

    text = (
        " Start         Length     Name                   Class\n"
        " 0001:00401000 00001000H .text                   CODE\n"
        "\n"
        "  Address             Publics by Name\n"
        "\n"
        " 0001:00001000       Unit1.Func\n"
        "\n"
        "Line numbers for X(Unit1.pas) segment 1\n"
        "\n"
        "   10  0001:00001000\n"
        "   11  0001:00001010\n"
        "\n"
        "Line numbers for X(Other.pas) segment 1\n"
        "\n"
        "   20  0001:00002000\n"
        "\n"
        "Line numbers for X(Unit1.pas) segment 1\n"
        "\n"
        "   30  0001:00003000\n"
    )
    mp = tmp_path / "mini.map"
    mp.write_text(text, encoding="utf-8")
    parsed = DelphiMap.parse(mp)
    unit1_lines = [ln for ln, _seg, _off in parsed.lines_by_file["unit1.pas"]]
    other_lines = [ln for ln, _seg, _off in parsed.lines_by_file["other.pas"]]
    assert unit1_lines == [10, 11, 30]
    assert other_lines == [20]


def test_proc_at(tds):
    for stream in tds.streams:
        for sym in stream:
            if sym.kind == "proc" and "ZZMethod" in sym.name:
                hit = tds.proc_at(stream, sym.seg, sym.offset + 3)
                assert hit is sym
                return
    raise AssertionError("ZZMethod proc record not found")


def test_types(tds):
    tclass = tds.types_by_name.get("TZZClass")
    assert tclass is not None
    members = {m.name: m for m in tclass.members}
    assert members["ZZFieldInt"].offset == 0
    assert members["ZZFieldStr"].offset == 4
    # Variable typeIdx linkage (aliases self/self-1/self-2).
    obj_var = tds.globals_named("ZZGlobalObj")[0]
    assert tds.type_for_idx(obj_var.type_idx) is tclass


def test_tds_variables_e2e(tmp_path):
    """Live debug stop: locals/params/globals by name from .tds."""
    if not DCC32.exists():
        pytest.skip("dcc32 not found")
    from delphi_mcp_server.debugger import Win32Debugger

    src = tmp_path / "ProbeTdsTest.dpr"
    src.write_text(PROBE_SRC, encoding="utf-8")
    proc = subprocess.run(
        [str(DCC32), "-$D+", "-GD", "-M", "-VT", str(src)],
        cwd=tmp_path, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    exe = tmp_path / "ProbeTdsTest.exe"
    assert exe.exists()

    line_no = next(
        i for i, l in enumerate(PROBE_SRC.splitlines(), start=1)
        if "ZZGlobalInt := QL1 + AQ2 + AQ3" in l
    )
    method_line = next(
        i for i, l in enumerate(PROBE_SRC.splitlines(), start=1)
        if "ZZGlobalInt := ZZLocalInt + Length(AZZStr)" in l
    )

    eng = Win32Debugger()
    try:
        launched = eng.launch(str(exe))
        assert launched["state"] == "stopped"
        assert eng.tds is not None
        bp_m = eng.set_breakpoint(file="ProbeTdsTest.dpr", line=method_line)
        assert "error" not in bp_m and bp_m["enabled"]
        bp = eng.set_breakpoint(file="ProbeTdsTest.dpr", line=line_no)
        assert "error" not in bp and bp["enabled"]

        # First stop: inside ZZMethod (register variables).
        stop_m = eng.continue_run("continue", 30.0)
        assert stop_m["reason"] == "breakpoint"
        assert "ZZMethod" in (stop_m.get("symbol") or "")
        mvars = {v["name"]: v for v in eng.variables()["variables"]}
        regs = eng.registers(eng.current_tid)
        assert int(mvars["Self"]["value"], 16) == regs["ebx"]
        assert int(mvars["AZZParam"]["value"], 16) == 42
        assert int(mvars["ZZLocalInt"]["value"], 16) == 84

        # Line stepping lands on a different source line.
        stepped = eng.step_line()
        assert stepped["reason"] == "step_into", stepped
        assert stepped.get("line") != stop_m.get("line"), stepped

        stop = eng.continue_run("continue", 30.0)
        assert stop["reason"] == "breakpoint"
        tid = eng.current_tid

        variables = {v["name"]: v for v in eng.variables()["variables"]}
        # QL1 = AQ1 + AQ4 + AQ5 = 1 + 4 + 5 (already assigned)
        assert variables["QL1"]["kind"] == "stackvar"
        assert int(variables["QL1"]["value"], 16) == 10
        assert int(variables["AQ4"]["value"], 16) == 4   # stack param
        assert int(variables["AQ5"]["value"], 16) == 5   # stack param
        assert variables["QL2"]["value"] is not None     # pointer slot

        # Eval by variable name (locals and globals).
        assert eng._evaluate("QL1", tid) == 10
        assert eng._evaluate("QL1 + AQ4", tid) == 14
        # ZZMethod ran before: ZZGlobalInt = (42 + 42) + Length('probe') = 89.
        assert eng._evaluate("ZZGlobalInt", tid) == 89

        globs = {g["name"]: g for g in eng.globals_list("ZZGlobal")}
        assert int(globs["_ZZGlobalInt"]["value"], 16) == 89
        assert globs["_ZZGlobalInt"]["address"] is not None
        # String globals decode to text, not a pointer.
        assert globs["_ZZGlobalStr"]["value"] == "probe"

        # Dotted field access through TDS type info: main set
        # ZZGlobalObj.ZZFieldInt := 42 before calling QQProc5.
        assert eng._evaluate("ZZGlobalObj.ZZFieldInt", tid) == 42
        fields = eng.fields("ZZGlobalObj")
        fmap = {f["name"]: f for f in fields["fields"]}
        assert "ZZFieldInt" in fmap
        assert int(fmap["ZZFieldInt"]["value"], 16) == 42
        # Unset string field decodes to empty text.
        assert fmap["ZZFieldStr"]["value"] == ""
        # Record global: fields addressed directly (no VMT slot).
        assert eng._evaluate("ZZGlobalRec.ZZRecInt", tid) == 7

        # Function search + call without UI input: Sum3 with three
        # register args (EAX/EDX/ECX) and two stack args.
        found = eng.find_procs("Sum3")
        assert found and found[0]["address"], found
        called = eng.call_function(
            symbol="Sum3", args=[10, 20, 12, 100, 1000]
        )
        assert called["outcome"] == "returned", called
        assert int(called["result"], 16) == 1142
        # Context restored: still stopped in QQProc5, QL1 intact.
        assert eng.current_tid == tid
        assert eng._evaluate("QL1", tid) == 10
    finally:
        try:
            eng.detach()
        except Exception:
            pass


PROBE_X64_SRC = r"""
program ProbeX64;

{$APPTYPE CONSOLE}

type
  TX64Rec = record
    RX64Int: Integer;
    RX64Ptr: Pointer;
    RX64Str: string;
    RX64I64: Int64;
  end;

  TX64Class = class
    FX64Int: Integer;
    FX64Str: string;
    procedure MX64Method(PA: Integer; PB: string);
  end;

var
  XX64GlobalInt: Integer;
  XX64GlobalStr: string;
  XX64GlobalObj: TX64Class;
  XX64GlobalRec: TX64Rec;

procedure TX64Class.MX64Method(PA: Integer; PB: string);
var
  LX64Local: Integer;
begin
  LX64Local := PA + FX64Int + Length(PB);
  XX64GlobalInt := LX64Local;
end;

procedure PX64Proc(P1, P2, P3, P4, P5, P6: Integer);
var
  L1: Integer;
begin
  L1 := P1 + P2 + P3 + P4 + P5 + P6;
  XX64GlobalInt := L1;
end;

begin
  XX64GlobalInt := 42;
  XX64GlobalStr := 'x64probe';
  XX64GlobalObj := TX64Class.Create;
  XX64GlobalObj.FX64Int := 5;
  XX64GlobalObj.MX64Method(XX64GlobalInt, XX64GlobalStr);
  XX64GlobalRec.RX64Int := 7;
  XX64GlobalRec.RX64I64 := 9;
  PX64Proc(1, 2, 3, 4, 5, 6);
end.
"""


def test_x64_symbols_and_call(tmp_path):
    """Win64: TDS globals/records resolve; debug_call with register
    and stack arguments (P5/P6) works."""
    dcc64 = DCC32.with_name("dcc64.exe")
    if not dcc64.exists():
        pytest.skip("dcc64 not found")
    from delphi_mcp_server.debugger import Win32Debugger

    src = tmp_path / "ProbeX64.dpr"
    src.write_text(PROBE_X64_SRC, encoding="utf-8")
    proc = subprocess.run(
        [str(dcc64), "-$D+", "-GD", "-M", "-VT", str(src)],
        cwd=tmp_path, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    exe = tmp_path / "ProbeX64.exe"
    assert exe.exists()

    eng = Win32Debugger()
    try:
        launched = eng.launch(str(exe))
        assert launched["state"] == "stopped"
        assert eng.tds is not None
        assert not eng.target32

        # Global names carry a decimal length prefix on Win64 TDS;
        # the parser strips it.
        globs = {g["name"]: g for g in eng.globals_list("XX64Global")}
        assert "_XX64GlobalInt" in globs or "XX64GlobalInt" in globs

        found = eng.find_procs("PX64Proc")
        assert found and found[0]["address"], found

        bp = eng.set_breakpoint(symbol="ProbeX64.PX64Proc")
        assert "error" not in bp and bp["enabled"]
        stop = eng.continue_run("continue", 30.0)
        assert stop["reason"] == "breakpoint", stop
        tid = eng.current_tid

        # Record fields at x64 offsets (Int@0, Ptr@8, Str@16, I64@24).
        assert eng._evaluate("XX64GlobalRec.RX64Int", tid) == 7
        assert eng._evaluate("XX64GlobalRec.RX64I64", tid) == 9

        # Call with 4 register args + 2 stack args: 10+20+...+60 = 210.
        called = eng.call_function(
            symbol="ProbeX64.PX64Proc", args=[10, 20, 30, 40, 50, 60]
        )
        assert called["outcome"] == "returned", called
        assert eng._evaluate("XX64GlobalInt", tid) == 210
    finally:
        try:
            eng.detach()
        except Exception:
            pass


def test_class_offsets_after_method_pointers(tds):
    # Method pointers are 8 bytes on Win32 and Boolean is 1 byte; the old
    # parser read the previous member's offset and treated every field
    # as pointer-sized. Offsets are relative to the first field (VMT
    # slot excluded); methods and properties are not fields.
    tcls = tds.types_by_name.get("TZZEvClass")
    assert tcls is not None
    members = {m.name: m for m in tcls.members}
    assert "ZZEvMethod" not in members
    assert "ZZFlagProp" not in members
    offs = {n: members[n].offset for n in
            ("FZZConn", "FZZLog", "FZZStop", "FZZFlag", "FZZFlag2", "FZZId")}
    assert offs == {"FZZConn": 0, "FZZLog": 4, "FZZStop": 12,
                    "FZZFlag": 20, "FZZFlag2": 21, "FZZId": 28}, offs
    sizes = dict(zip((m.name for m in tcls.members), tds.member_sizes(tcls)))
    assert sizes["FZZFlag"] == 1
    assert sizes["FZZId"] == 8
    assert sizes["FZZConn"] == 4


def test_offsets_after_large_member_and_in_descendant(tds):
    # A field after a 100-byte array and the first own field of a
    # descendant both jump more than 64 bytes; the sanity fallback must
    # keep their real offsets (relative to the first field, VMT excluded).
    big = {m.name: m.offset for m in tds.types_by_name["TZZBig"].members}
    assert big == {"FZZBuf": 0, "FZZAfter": 100}, big
    der = {m.name: m.offset for m in tds.types_by_name["TZZDerived"].members}
    assert der == {"FZZDerived": 104}, der
