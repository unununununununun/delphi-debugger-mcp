"""End-to-end debugger tests against a real Delphi console application.

Skipped when RAD Studio (dcc32) is not present on the machine.
The target loops forever (Sleep in a repeat), so launch/attach always
have a live process to break into.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from delphi_mcp_server.debugger import Breakpoint, DebuggerError, Win32Debugger
from test_server import STUDIO, requires_studio  # noqa: F401  (shared fixture helpers)

# Pure-System busy loop (no Windows unit needed for a direct dcc32 build).
LOOP_DPR = """program LoopApp;

{$APPTYPE CONSOLE}

var
  total: Integer;

begin
  total := 0;
  repeat
    total := total + 1;
    if total >= 1000000 then
      total := 0;
  until False;
end.
"""
LOOP_LINE_INCREMENT = 11  # "total := total + 1;"


def build_loop_app(tmp_path: Path) -> Path:
    src = tmp_path / "LoopApp.dpr"
    src.write_text(LOOP_DPR)
    dcc = STUDIO / "bin" / "dcc32.exe"  # type: ignore[union-attr]
    subprocess.run(
        [str(dcc), "-GD", "-M", "-Od", str(src)],
        cwd=tmp_path, check=True, capture_output=True, text=True, timeout=120,
    )
    exe = tmp_path / "LoopApp.exe"
    assert exe.exists(), "test app failed to build"
    assert (tmp_path / "LoopApp.map").exists(), "detailed map missing"
    return exe


def make_engine(project_dir: Path) -> Win32Debugger:
    return Win32Debugger(project_dir_resolver=lambda: project_dir)


@requires_studio
def test_launch_breakpoint_step_and_detach(tmp_path):
    exe = build_loop_app(tmp_path)
    engine = make_engine(tmp_path)
    pid: int | None = None
    try:
        status = engine.launch(exe_path=str(exe))
        pid = status["pid"]
        assert status["state"] == "stopped", status
        assert status["arch"] == "Win32"
        assert Path(status["exe"]).name == "LoopApp.exe"
        assert engine.map is not None, "engine did not load the .map file"

        bp = engine.set_breakpoint(file="LoopApp.dpr", line=LOOP_LINE_INCREMENT)
        bp_addr = int(bp["address"], 16)
        assert bp_addr != 0

        stop = engine.continue_run("continue", timeout_s=15.0)
        assert stop["reason"] == "breakpoint", stop
        assert stop.get("line") == LOOP_LINE_INCREMENT, stop
        assert stop.get("file", "").endswith("loopapp.dpr"), stop

        regs = engine.registers()
        assert regs["eip"] == bp_addr, regs

        tid = engine.current_tid
        assert tid is not None
        assert engine._evaluate("1+2*3", tid) == 7
        assert engine._evaluate("eip", tid) == bp_addr

        # Original byte is restored while stopped on the breakpoint.
        raw = engine.read_memory_bytes(bp_addr, 1)
        assert raw[0] != 0xCC

        engine.set_register("eax", 0x1234)
        assert engine.registers()["eax"] == 0x1234

        # Step over the breakpoint instruction.
        stop2 = engine.continue_run("step_into", timeout_s=15.0)
        assert stop2["reason"] == "step_into", stop2
        assert engine.registers()["eip"] != bp_addr

        # Conditional breakpoint that never passes: process keeps running
        # through it and the continue call ends by timeout interrupt.
        engine.delete_breakpoint(bp["id"])
        false_bp = engine.set_breakpoint(
            file="LoopApp.dpr", line=LOOP_LINE_INCREMENT, condition="1==2"
        )
        stop3 = engine.continue_run("continue", timeout_s=3.0)
        assert stop3["reason"] == "interrupted", stop3
        listed = {b["id"]: b for b in engine.list_breakpoints()}
        assert listed[false_bp["id"]]["hit_count"] >= 1, listed

        # Hardware execute breakpoint on the same line (condition true).
        engine.delete_breakpoint(false_bp["id"])
        hw_bp = engine.set_breakpoint(
            file="LoopApp.dpr", line=LOOP_LINE_INCREMENT, kind="hw_exec"
        )
        stop4 = engine.continue_run("continue", timeout_s=15.0)
        if stop4["reason"] != "hardware_breakpoint":
            print("STOP4:", stop4)
            print("BYTE at bp:", engine.read_memory_bytes(bp_addr, 4).hex())
            print("BPS:", engine.list_breakpoints())
            print("THREADS:", engine.threads, "current:", engine.current_tid,
                  "main:", engine.main_tid)
            for ev in list(engine.events)[-25:]:
                print("EV:", ev["kind"], ev["text"])
        assert stop4["reason"] == "hardware_breakpoint", stop4
        assert stop4["breakpoint_id"] == hw_bp["id"]
        engine.delete_breakpoint(hw_bp["id"])

        # Stack + disassembly at a fresh software-breakpoint stop.
        engine.set_breakpoint(file="LoopApp.dpr", line=LOOP_LINE_INCREMENT)
        stop5 = engine.continue_run("continue", timeout_s=15.0)
        assert stop5["reason"] == "breakpoint", stop5
        frames = engine.stack_frames()
        assert len(frames["frames"]) >= 1
        disasm = engine.disassemble(count=5)
        assert disasm["instructions"], disasm

        result = engine.detach()
        assert result["state"] == "no_session"
    finally:
        if pid:
            subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                capture_output=True, timeout=30,
            )


@requires_studio
def test_attach_and_breakpoint(tmp_path):
    exe = build_loop_app(tmp_path)
    proc = subprocess.Popen([str(exe)])
    engine = make_engine(tmp_path)
    try:
        time.sleep(0.3)
        assert proc.poll() is None
        status = engine.attach(proc.pid)
        assert status["state"] == "stopped", status

        engine.set_breakpoint(file="LoopApp.dpr", line=LOOP_LINE_INCREMENT)
        stop = engine.continue_run("continue", timeout_s=15.0)
        assert stop["reason"] == "breakpoint", stop
        assert stop.get("line") == LOOP_LINE_INCREMENT, stop

        engine.terminate()
        assert engine.status()["state"] == "no_session"
    finally:
        if proc.poll() is None:
            proc.kill()
        engine.terminate()


@requires_studio
def test_debugger_via_mcp_tools(tmp_path):
    """Full loop through the MCP tool layer, in a subprocess.

    In-process FastMCP call_tool intermittently deadlocks under pytest
    (loop never wakes for a completed pool future; workers idle, proven
    with py-spy), while the same calls in a plain process - the real
    server topology - are reliable. The scenario therefore runs as a
    subprocess with its own timeout watchdog.
    """
    exe = build_loop_app(tmp_path)
    scenario = Path(__file__).with_name("mcp_scenario.py")
    try:
        proc = subprocess.run(
            [sys.executable, str(scenario), str(exe), str(tmp_path)],
            capture_output=True, text=True, timeout=90,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "MCP_SCENARIO_OK" in proc.stdout, proc.stdout + proc.stderr
    finally:
        subprocess.run(
            ["taskkill", "/F", "/IM", "LoopApp.exe"],
            capture_output=True, timeout=30,
        )


def test_hw_breakpoint_dr7_encoding():
    # Pure encoding check: DR7 local-enable bit0, RW/LEN fields at 16+4*slot.
    engine = Win32Debugger()
    bp_write = Breakpoint(id=1, kind="hw_write", address=0x1000, size=4)
    dr7 = engine._dr7_set_slot(0, 0, bp_write, True)
    assert dr7 & 0b1 == 1  # L0 enable
    assert (dr7 >> 16) & 0b11 == 0b01  # RW = write-only
    assert (dr7 >> 18) & 0b11 == 0b11  # LEN = 4 bytes

    bp_exec = Breakpoint(id=2, kind="hw_exec", address=0x2000, size=1)
    dr7 = engine._dr7_set_slot(0, 2, bp_exec, True)
    assert (dr7 >> 4) & 0b1 == 1  # L2 enable (bits: L0,G0,L1,G1,L2,...)
    assert (dr7 >> (16 + 8)) & 0b11 == 0b00  # RW = execute
    assert (dr7 >> (16 + 8 + 2)) & 0b11 == 0b00  # LEN = 1 byte

    bp_read = Breakpoint(id=3, kind="hw_read", address=0x3000, size=8)
    dr7 = engine._dr7_set_slot(0, 1, bp_read, True)
    assert (dr7 >> 2) & 0b1 == 1
    assert (dr7 >> (16 + 4)) & 0b11 == 0b11  # RW = read/write
    assert (dr7 >> (16 + 4 + 2)) & 0b11 == 0b10  # LEN = 8 bytes

    # Disabling clears only the enable bit, keeps RW/LEN programmed.
    dr7_off = engine._dr7_set_slot(dr7, 1, bp_read, False)
    assert (dr7_off >> 2) & 0b1 == 0
    assert (dr7_off >> (16 + 4)) & 0b11 == 0b11


def test_no_session_errors(tmp_path):
    engine = make_engine(tmp_path)
    assert engine.status()["state"] == "no_session"
    with pytest.raises(Exception):
        engine.registers()
    assert os.pathsep  # keep os import used across platforms


STEP_DPR = """program StepApp;

{$APPTYPE CONSOLE}

var
  S: string;
  N: Integer;

begin
  N := 12345;
  Str(N, S);
  N := Length(S);
  if N = 5 then N := 0;
end.
"""


@requires_studio
def test_step_line_runs_over_rtl_call(tmp_path):
    # Str() calls into System without line info: step_line must run it to
    # the return address instead of single-stepping thousands of RTL
    # instructions.
    src = tmp_path / "StepApp.dpr"
    src.write_text(STEP_DPR)
    dcc = STUDIO / "bin" / "dcc32.exe"  # type: ignore[union-attr]
    subprocess.run(
        [str(dcc), "-GD", "-M", "-$O-", str(src)],
        cwd=tmp_path, check=True, capture_output=True, text=True, timeout=120,
    )
    engine = make_engine(tmp_path)
    try:
        engine.launch(exe_path=str(tmp_path / "StepApp.exe"))
        engine.set_breakpoint(file="StepApp.dpr", line=11)
        stop = engine.continue_run("continue", timeout_s=15.0)
        assert stop.get("line") == 11, stop
        t0 = time.monotonic()
        stop2 = engine.step_line(timeout_s=30.0)
        assert stop2["reason"] == "step_into", stop2
        assert stop2.get("line") == 12, stop2
        assert time.monotonic() - t0 < 10.0
        assert engine.read_memory_bytes(int(stop2["address"], 16), 1)[0] != 0xCC
    finally:
        engine.terminate()


PROC_DPR = """program StepProc;

{$APPTYPE CONSOLE}

var
  N: Integer;

procedure Bump;
begin
  N := N + 1;
end;

begin
  N := 0;
  Bump;
  Bump;
  if N = 2 then N := 0;
end.
"""


def _build(tmp_path: Path, name: str, source: str) -> Path:
    src = tmp_path / f"{name}.dpr"
    src.write_text(source)
    dcc = STUDIO / "bin" / "dcc32.exe"  # type: ignore[union-attr]
    subprocess.run(
        [str(dcc), "-GD", "-M", "-$O-", str(src)],
        cwd=tmp_path, check=True, capture_output=True, text=True, timeout=120,
    )
    return tmp_path / f"{name}.exe"


@requires_studio
def test_step_line_f8_and_into(tmp_path):
    exe = _build(tmp_path, "StepProc", PROC_DPR)
    engine = make_engine(tmp_path)
    try:
        engine.launch(exe_path=str(exe))
        engine.set_breakpoint(file="StepProc.dpr", line=15)
        assert engine.continue_run("continue", 15.0).get("line") == 15
        # Default F8 runs the project procedure Bump as a whole.
        stop = engine.step_line()
        assert stop["reason"] == "step_into" and stop.get("line") == 16, stop
        # into=True enters it (F7-like).
        stop = engine.step_line(into=True)
        assert stop.get("line") in (9, 10), stop
        assert "Bump" in (stop.get("symbol") or ""), stop
    finally:
        engine.terminate()


@requires_studio
def test_continue_timeout_without_break_in(tmp_path):
    exe = build_loop_app(tmp_path)
    engine = make_engine(tmp_path)
    try:
        engine.launch(exe_path=str(exe))
        stop = engine.continue_run("continue", 1.0, break_in=False)
        assert stop["reason"] == "running", stop
        assert engine.status()["state"] == "running"
        with pytest.raises(DebuggerError, match="running"):
            engine.step_line()
    finally:
        engine.terminate()


@requires_studio
def test_terminate_releases_exe(tmp_path):
    exe = build_loop_app(tmp_path)
    engine = make_engine(tmp_path)
    engine.launch(exe_path=str(exe))
    engine.set_breakpoint(file="LoopApp.dpr", line=LOOP_LINE_INCREMENT)
    assert engine.continue_run("continue", 15.0)["reason"] == "breakpoint"
    res = engine.terminate()
    assert res.get("terminated") is True, res
    assert engine.status()["state"] == "no_session"
    # A drained, really dead process no longer locks its image.
    deadline = time.monotonic() + 10
    while True:
        try:
            exe.unlink()
            break
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


@requires_studio
def test_detach_after_step_keeps_target_alive(tmp_path):
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    exe = build_loop_app(tmp_path)
    engine = make_engine(tmp_path)
    pid = engine.launch(exe_path=str(exe))["pid"]
    engine.set_breakpoint(file="LoopApp.dpr", line=LOOP_LINE_INCREMENT)
    assert engine.continue_run("continue", 15.0)["reason"] == "breakpoint"
    engine.continue_run("step_into", 15.0)  # leaves TF armed
    assert engine.detach().get("detached") is True
    time.sleep(1.5)
    h = k32.OpenProcess(0x0400 | 0x0001, False, pid)
    assert h, "process vanished after detach"
    try:
        code = ctypes.c_ulong()
        k32.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(code))
        # A stray TF would have killed it with EXCEPTION_SINGLE_STEP.
        assert code.value == 259, code.value  # STILL_ACTIVE
    finally:
        k32.TerminateProcess(ctypes.c_void_p(h), 0)
        k32.CloseHandle(ctypes.c_void_p(h))
