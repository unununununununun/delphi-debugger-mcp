"""Win32 Debug API debugger engine for Delphi targets.

RAD Studio ships no standalone command-line debugger in its ``bin``
folder: only IDE packages (dbkdebugide260.bpl and friends, which need
the IDE as host), the IDE debug kernel ``dbkw64_26_0.exe`` with an
undocumented IPC protocol, and ``androidgdb.exe``. This module therefore
implements the debugger directly on the Windows Debug API via ctypes -
the same mechanism every Windows debugger uses:

* ``CreateProcess`` with DEBUG_PROCESS / ``DebugActiveProcess``,
* ``WaitForDebugEvent`` / ``ContinueDebugEvent`` event loop,
* software breakpoints (INT3) and hardware breakpoints (DR0-DR7),
  including conditional breakpoints with on-hit actions,
* single-step via the TF EFLAGS bit, step-over via capstone,
* thread contexts (registers), process memory read/write,
  threads, modules and a frame-chain call stack.

Symbol and line resolution comes from the detailed ``.map`` file that
the compiler server generates (``-GD -M`` / ``DCC_MapFile=3``): segments,
publics and the per-file line-number tables. When a ``.tds`` file sits
next to the executable (``cc32 -VT`` / ``DCC_DebugInfoInTds``), variable
names are resolved too: globals by name and procedure locals/params
(stack slots read at ebp+offset) in expressions and via the
``debug_variables`` / ``debug_globals`` tools.
"""

from __future__ import annotations

import asyncio
import bisect
import ctypes
import ctypes.wintypes as wt
import json
import os
import queue
import re
import struct
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .tds import TdsFile, _demangle

try:
    import capstone
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

    _HAS_CAPSTONE = True
except Exception:  # pragma: no cover - capstone is a hard dependency
    capstone = None  # type: ignore[assignment]
    _HAS_CAPSTONE = False


# ---------------------------------------------------------------------------
# Win32 constants
# ---------------------------------------------------------------------------

DEBUG_PROCESS = 0x00000001
CREATE_NEW_CONSOLE = 0x00000010

PROCESS_TERMINATE = 0x0001
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
PROCESS_ALL_ACCESS = 0x001F0FFF

THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_QUERY_INFORMATION = 0x0040

EXCEPTION_DEBUG_EVENT = 1
CREATE_THREAD_DEBUG_EVENT = 2
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_THREAD_DEBUG_EVENT = 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
UNLOAD_DLL_DEBUG_EVENT = 7
OUTPUT_DEBUG_STRING_EVENT = 8
RIP_EVENT = 9

STATUS_BREAKPOINT = 0x80000003
STATUS_SINGLE_STEP = 0x80000004
# WOW64 targets report breakpoint/single-step to a 64-bit debugger with
# the WX86 codes instead of the native STATUS_* ones. Both flavours must
# be handled identically (verified empirically: INT3 in a Win32 target
# arrives as STATUS_WX86_BREAKPOINT, DR hits/TF steps as
# STATUS_WX86_SINGLE_STEP).
STATUS_WX86_BREAKPOINT = 0x4000001F
STATUS_WX86_SINGLE_STEP = 0x4000001E

DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

EFLAGS_TF = 0x00000100  # trap flag: single-step

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000

TH32CS_SNAPTHREAD = 0x00000004
LIST_MODULES_ALL = 0x03

# CONTEXT flags (i386 / WOW64 and AMD64 flavours)
_CTX_X86_FULL = 0x00010007  # CONTROL | INTEGER | SEGMENTS
_CTX_X86_DEBUG = 0x00010010
_CTX_X64_FULL = 0x00100007
_CTX_X64_DEBUG = 0x00100010


class DebuggerError(Exception):
    """Raised for engine-level failures (no session, bad address, ...)."""


def _win_error() -> str:
    code = ctypes.get_last_error()
    return f"Win32 error {code}: {ctypes.FormatError(code).strip()}"


# ---------------------------------------------------------------------------
# ctypes structures
# ---------------------------------------------------------------------------

class EXCEPTION_RECORD(ctypes.Structure):
    _fields_ = [
        ("ExceptionCode", wt.DWORD),
        ("ExceptionFlags", wt.DWORD),
        ("ExceptionRecord", ctypes.c_void_p),
        ("ExceptionAddress", ctypes.c_void_p),
        ("NumberParameters", wt.DWORD),
        ("ExceptionInformation", ctypes.c_size_t * 15),
    ]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD),
        ("dwFirstChance", wt.DWORD),
    ]


class CREATE_THREAD_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hThread", wt.HANDLE),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
    ]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wt.HANDLE),
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("lpBaseOfImage", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wt.DWORD),
        ("nDebugInfoSize", wt.DWORD),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wt.WORD),
    ]


class EXIT_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("dwExitCode", wt.DWORD)]


class LOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wt.HANDLE),
        ("lpBaseOfImage", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wt.DWORD),
        ("nDebugInfoSize", wt.DWORD),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wt.WORD),
    ]


class UNLOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("lpBaseOfImage", ctypes.c_void_p)]


class OUTPUT_DEBUG_STRING_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("lpDebugStringData", ctypes.c_void_p),
        ("fUnicode", wt.WORD),
        ("nDebugStringLength", wt.WORD),
    ]


class RIP_DEBUG_INFO(ctypes.Structure):
    _fields_ = [("dwError", wt.DWORD), ("dwType", wt.DWORD)]


class DEBUG_EVENT_U(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO),
        ("CreateThread", CREATE_THREAD_DEBUG_INFO),
        ("CreateProcessInfo", CREATE_PROCESS_DEBUG_INFO),
        ("ExitThread", EXIT_DEBUG_INFO),
        ("ExitProcess", EXIT_DEBUG_INFO),
        ("LoadDll", LOAD_DLL_DEBUG_INFO),
        ("UnloadDll", UNLOAD_DLL_DEBUG_INFO),
        ("DebugString", OUTPUT_DEBUG_STRING_DEBUG_INFO),
        ("RipInfo", RIP_DEBUG_INFO),
    ]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [
        ("dwDebugEventCode", wt.DWORD),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
        ("u", DEBUG_EVENT_U),
    ]


class FLOATING_SAVE_AREA(ctypes.Structure):
    _fields_ = [
        ("ControlWord", wt.DWORD),
        ("StatusWord", wt.DWORD),
        ("TagWord", wt.DWORD),
        ("ErrorOffset", wt.DWORD),
        ("ErrorSelector", wt.DWORD),
        ("DataOffset", wt.DWORD),
        ("DataSelector", wt.DWORD),
        ("RegisterArea", ctypes.c_ubyte * 80),
        ("Cr0NpxState", wt.DWORD),
    ]


class CONTEXT32(ctypes.Structure):
    """WOW64_CONTEXT (x86 target from a 64-bit debugger)."""

    _fields_ = [
        ("ContextFlags", wt.DWORD),
        ("Dr0", wt.DWORD), ("Dr1", wt.DWORD), ("Dr2", wt.DWORD), ("Dr3", wt.DWORD),
        ("Dr6", wt.DWORD), ("Dr7", wt.DWORD),
        ("FloatSave", FLOATING_SAVE_AREA),
        ("SegGs", wt.DWORD), ("SegFs", wt.DWORD), ("SegEs", wt.DWORD), ("SegDs", wt.DWORD),
        ("Edi", wt.DWORD), ("Esi", wt.DWORD), ("Ebx", wt.DWORD), ("Edx", wt.DWORD),
        ("Ecx", wt.DWORD), ("Eax", wt.DWORD),
        ("Ebp", wt.DWORD), ("Eip", wt.DWORD), ("SegCs", wt.DWORD),
        ("EFlags", wt.DWORD), ("Esp", wt.DWORD), ("SegSs", wt.DWORD),
        ("ExtendedRegisters", ctypes.c_ubyte * 512),
    ]


class M128A(ctypes.Structure):
    _fields_ = [("Low", ctypes.c_ulonglong), ("High", ctypes.c_ulonglong)]


class CONTEXT64(ctypes.Structure):
    """AMD64 CONTEXT (full-size layout, 1232 bytes)."""

    _fields_ = [
        ("P1Home", ctypes.c_ulonglong), ("P2Home", ctypes.c_ulonglong), ("P3Home", ctypes.c_ulonglong),
        ("P4Home", ctypes.c_ulonglong), ("P5Home", ctypes.c_ulonglong), ("P6Home", ctypes.c_ulonglong),
        ("ContextFlags", wt.DWORD), ("MxCsr", wt.DWORD),
        ("SegCs", wt.WORD), ("SegDs", wt.WORD), ("SegEs", wt.WORD),
        # SegGs was missing: the field named SegSs sat at GS's offset
        # (EFlags stayed correct only thanks to DWORD alignment).
        ("SegFs", wt.WORD), ("SegGs", wt.WORD), ("SegSs", wt.WORD),
        ("EFlags", wt.DWORD),
        ("Dr0", ctypes.c_ulonglong), ("Dr1", ctypes.c_ulonglong), ("Dr2", ctypes.c_ulonglong),
        ("Dr3", ctypes.c_ulonglong), ("Dr6", ctypes.c_ulonglong), ("Dr7", ctypes.c_ulonglong),
        ("Rax", ctypes.c_ulonglong), ("Rcx", ctypes.c_ulonglong), ("Rdx", ctypes.c_ulonglong),
        ("Rbx", ctypes.c_ulonglong), ("Rsp", ctypes.c_ulonglong), ("Rbp", ctypes.c_ulonglong),
        ("Rsi", ctypes.c_ulonglong), ("Rdi", ctypes.c_ulonglong),
        ("R8", ctypes.c_ulonglong), ("R9", ctypes.c_ulonglong), ("R10", ctypes.c_ulonglong),
        ("R11", ctypes.c_ulonglong), ("R12", ctypes.c_ulonglong), ("R13", ctypes.c_ulonglong),
        ("R14", ctypes.c_ulonglong), ("R15", ctypes.c_ulonglong),
        ("Rip", ctypes.c_ulonglong),
        # XMM_SAVE_AREA32 is 512 bytes; M128A * 26 (416) made the struct
        # 1136 bytes instead of 1232 and shifted every field after it.
        ("FltSave", ctypes.c_ubyte * 512),
        ("VectorRegister", M128A * 26),
        ("VectorControl", ctypes.c_ulonglong),
        ("DebugControl", ctypes.c_ulonglong),
        ("LastBranchToRip", ctypes.c_ulonglong),
        ("LastBranchFromRip", ctypes.c_ulonglong),
        ("LastExceptionToRip", ctypes.c_ulonglong),
        ("LastExceptionFromRip", ctypes.c_ulonglong),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD), ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wt.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


# --- prototypes -------------------------------------------------------------
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)


def _proto(func, restype, *argtypes):
    func.restype = restype
    if argtypes:
        func.argtypes = list(argtypes)
    return func


CloseHandle = _proto(_k32.CloseHandle, wt.BOOL, wt.HANDLE)
WaitForDebugEvent = _proto(
    _k32.WaitForDebugEvent, wt.BOOL, ctypes.POINTER(DEBUG_EVENT), wt.DWORD
)
ContinueDebugEvent = _proto(
    _k32.ContinueDebugEvent, wt.BOOL, wt.DWORD, wt.DWORD, wt.DWORD
)
DebugActiveProcess = _proto(_k32.DebugActiveProcess, wt.BOOL, wt.DWORD)
DebugActiveProcessStop = _proto(_k32.DebugActiveProcessStop, wt.BOOL, wt.DWORD)
DebugBreakProcess = _proto(_k32.DebugBreakProcess, wt.BOOL, wt.HANDLE)
OpenProcess = _proto(_k32.OpenProcess, wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
OpenThread = _proto(_k32.OpenThread, wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
SuspendThread = _proto(_k32.SuspendThread, wt.DWORD, wt.HANDLE)
ResumeThread = _proto(_k32.ResumeThread, wt.DWORD, wt.HANDLE)
GetThreadContext = _proto(_k32.GetThreadContext, wt.BOOL, wt.HANDLE, ctypes.c_void_p)
SetThreadContext = _proto(_k32.SetThreadContext, wt.BOOL, wt.HANDLE, ctypes.c_void_p)
Wow64GetThreadContext = _proto(
    _k32.Wow64GetThreadContext, wt.BOOL, wt.HANDLE, ctypes.POINTER(CONTEXT32)
)
Wow64SetThreadContext = _proto(
    _k32.Wow64SetThreadContext, wt.BOOL, wt.HANDLE, ctypes.POINTER(CONTEXT32)
)
ReadProcessMemory = _proto(
    _k32.ReadProcessMemory, wt.BOOL, wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
)
WriteProcessMemory = _proto(
    _k32.WriteProcessMemory, wt.BOOL, wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
)
VirtualProtectEx = _proto(
    _k32.VirtualProtectEx, wt.BOOL, wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
    wt.DWORD, ctypes.POINTER(wt.DWORD),
)
VirtualAllocEx = _proto(
    _k32.VirtualAllocEx, ctypes.c_void_p, wt.HANDLE, ctypes.c_void_p,
    ctypes.c_size_t, wt.DWORD, wt.DWORD,
)
VirtualFreeEx = _proto(
    _k32.VirtualFreeEx, wt.BOOL, wt.HANDLE, ctypes.c_void_p,
    ctypes.c_size_t, wt.DWORD,
)
VirtualQueryEx = _proto(
    _k32.VirtualQueryEx, wt.DWORD, wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_size_t,
)
CreateProcessW = _proto(
    _k32.CreateProcessW, wt.BOOL, wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p,
    ctypes.c_void_p, wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
)
TerminateProcess = _proto(_k32.TerminateProcess, wt.BOOL, wt.HANDLE, wt.UINT)
GetExitCodeProcess = _proto(
    _k32.GetExitCodeProcess, wt.BOOL, wt.HANDLE, ctypes.POINTER(wt.DWORD)
)
QueryFullProcessImageNameW = _proto(
    _k32.QueryFullProcessImageNameW, wt.BOOL, wt.HANDLE, wt.DWORD, wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
)
GetFinalPathNameByHandleW = _proto(
    _k32.GetFinalPathNameByHandleW, wt.DWORD, wt.HANDLE, wt.LPWSTR, wt.DWORD,
    wt.DWORD,
)
IsWow64Process2 = _proto(
    _k32.IsWow64Process2, wt.BOOL, wt.HANDLE, ctypes.POINTER(wt.WORD),
    ctypes.POINTER(wt.WORD),
)
EnumProcessModulesEx = _proto(
    _psapi.EnumProcessModulesEx, wt.BOOL, wt.HANDLE, ctypes.POINTER(ctypes.c_void_p),
    wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD,
)
GetModuleFileNameExW = _proto(
    _psapi.GetModuleFileNameExW, wt.DWORD, wt.HANDLE, ctypes.c_void_p, wt.LPWSTR,
    wt.DWORD,
)
GetModuleInformation = _proto(
    _psapi.GetModuleInformation, wt.BOOL, wt.HANDLE, ctypes.c_void_p,
    ctypes.POINTER(MODULEINFO), wt.DWORD,
)
FlushInstructionCache = _proto(
    _k32.FlushInstructionCache, wt.BOOL, wt.HANDLE, ctypes.c_void_p,
    ctypes.c_size_t,
)


def _close(handle: int | None) -> None:
    if handle:
        CloseHandle(handle)


# ---------------------------------------------------------------------------
# PE helpers
# ---------------------------------------------------------------------------

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664


def parse_pe_info(path: Path) -> tuple[int, int, int, int]:
    """Return (machine, image base, SizeOfImage, entry-point RVA)."""
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise DebuggerError(f"Not a PE file: {path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise DebuggerError(f"Not a PE file: {path}")
    machine, _nsec, _tstamp, _symtab, _nsyms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:  # PE32
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
    elif magic == 0x20B:  # PE32+
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    else:
        raise DebuggerError(f"Unknown PE optional header magic 0x{magic:04X}")
    # SizeOfImage is at optional-header offset 56 for both PE32 and PE32+.
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    # AddressOfEntryPoint (RVA) is at optional-header offset 16.
    entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
    _ = opt_size
    return machine, int(image_base), int(size_of_image), int(entry_rva)


# ---------------------------------------------------------------------------
# .map file (segments, publics, line numbers)
# ---------------------------------------------------------------------------

_SEGMENT_RE = re.compile(r"^\s*(\d+):([0-9A-Fa-f]+)\s+([0-9A-Fa-f]+)H\s+(\S+)")
_PUBLIC_RE = re.compile(r"^\s*(\d+):([0-9A-Fa-f]+)\s{2,}(\S+)\s*$")
_DETAILED_RE = re.compile(
    r"^\s*(\d+):([0-9A-Fa-f]+)\s+([0-9A-Fa-f]+)\s+C=\S+\s+S=\S+\s+G=\S+\s+M=(\S+)"
)
_LINEHDR_RE = re.compile(r"Line numbers for\s+\S+\(([^)]+)\)\s+segment\s+(\S+)")
_LINEPAIR_RE = re.compile(r"(\d+)\s+(\d+):([0-9A-Fa-f]+)")


@dataclass
class MapSegment:
    index: int
    pref_addr: int
    size: int
    name: str


@dataclass
class ModuleInfo:
    base: int
    size: int
    path: str

    @property
    def name(self) -> str:
        return Path(self.path).name if self.path else ""


class DelphiMap:
    """Parsed detailed .map: segments, publics and line-number tables."""

    def __init__(self) -> None:
        self.segments: dict[int, MapSegment] = {}
        # lower-cased public name -> (segment index, offset, original name)
        self.publics: dict[str, tuple[int, int, str]] = {}
        # lower-cased source basename -> [(line, seg, offset)]
        self.lines_by_file: dict[str, list[tuple[int, int, int]]] = {}
        # segment index -> sorted [(preferred VA, file basename, line)]
        self._seg_lines: dict[int, list[tuple[int, str, int]]] = {}
        self.entry_point_pref: int | None = None
        # segment index -> sorted [(start offset, end offset, module name)] from 'Detailed map of segments'
        self.module_ranges: dict[int, list[tuple[int, int, str]]] = {}
        # (segment index, offset) -> module named in the 'Line numbers for MODULE(file)' header
        self._line_module: dict[tuple[int, int], str] = {}
        # Every public in map order. ``publics`` is keyed by name, so
        # overloaded routines collapse to one entry there; address
        # lookups need all of them.
        self.public_list: list[tuple[int, int, str]] = []
        # segment index -> sorted preferred VAs of _seg_lines (bisect keys)
        self._seg_line_keys: dict[int, list[int]] = {}
        # segment index -> (sorted VAs, names) of public_list (bisect keys)
        self._seg_publics: dict[int, tuple[list[int], list[str]]] = {}

    @classmethod
    def parse(cls, path: Path) -> "DelphiMap":
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("cp1251", errors="ignore")
        m = cls()
        section: str | None = None
        current_file: str | None = None
        lines_seen = False
        current_module = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Start") and "Length" in stripped:
                section = "segments"
                continue
            if stripped.startswith("Detailed map of segments"):
                section = "detailed"
                continue
            # Real header is "  Address             Publics by Name".
            if "Publics by Name" in stripped:
                section = "publics"
                continue
            if "Publics by Value" in stripped:
                section = None
                continue
            hdr = _LINEHDR_RE.search(line)
            if hdr:
                section = "lines"
                current_file = Path(hdr.group(1)).name.lower()
                current_module = line.split("Line numbers for", 1)[1].strip().split("(", 1)[0]
                lines_seen = False
                continue
            if stripped.startswith("Bound resource files"):
                section = None
                current_file = None
                continue
            if section == "detailed":
                dm = _DETAILED_RE.match(line)
                if dm:
                    o = int(dm.group(2), 16)
                    m.module_ranges.setdefault(int(dm.group(1)), []).append(
                        (o, o + int(dm.group(3), 16), dm.group(4)))
                continue
            if section == "segments":
                sm = _SEGMENT_RE.match(line)
                if sm:
                    idx = int(sm.group(1))
                    m.segments[idx] = MapSegment(
                        index=idx,
                        pref_addr=int(sm.group(2), 16),
                        size=int(sm.group(3), 16),
                        name=sm.group(4),
                    )
                continue
            if section == "publics":
                pm = _PUBLIC_RE.match(line)
                if pm:
                    seg = int(pm.group(1))
                    off = int(pm.group(2), 16)
                    name = pm.group(3)
                    if not name.endswith("..."):
                        m.publics[name.lower()] = (seg, off, name)
                        m.public_list.append((seg, off, name))
                continue
            if section == "lines":
                if not stripped:
                    # Real maps have a blank line right after the header;
                    # the section ends only once entries were collected.
                    if current_file and lines_seen:
                        section = None
                        current_file = None
                    continue
                if current_file is None:
                    continue
                for lm in _LINEPAIR_RE.finditer(line):
                    lines_seen = True
                    lno = int(lm.group(1))
                    seg = int(lm.group(2))
                    off = int(lm.group(3), 16)
                    m._line_module[(seg, off)] = current_module
                    m.lines_by_file.setdefault(current_file, []).append(
                        (lno, seg, off)
                    )
                continue
            if "Program entry point at" in line:
                mm = re.search(r"(\d+):([0-9A-Fa-f]+)", line)
                if mm:
                    seg = m.segments.get(int(mm.group(1)))
                    if seg:
                        m.entry_point_pref = seg.pref_addr + int(mm.group(2), 16)
        # Build per-segment sorted line index for address -> line lookups.
        for fname, entries in m.lines_by_file.items():
            for lno, seg, off in entries:
                segm = m.segments.get(seg)
                if segm is None:
                    continue
                m._seg_lines.setdefault(seg, []).append(
                    (segm.pref_addr + off, fname, lno)
                )
        for seg_idx, lst in m._seg_lines.items():
            lst.sort()
            # Address -> line runs on every single step; a linear scan
            # over ~100k entries made step_line slow on large projects.
            m._seg_line_keys[seg_idx] = [e[0] for e in lst]
        by_seg: dict[int, list[tuple[int, str]]] = {}
        for seg, off, name in m.public_list:
            segm = m.segments.get(seg)
            if segm is not None:
                by_seg.setdefault(seg, []).append((segm.pref_addr + off, name))
        for seg_idx, items in by_seg.items():
            items.sort()
            m._seg_publics[seg_idx] = ([v for v, _ in items], [n for _, n in items])
        for lst in m.module_ranges.values():
            lst.sort()
        return m

    # -- address math --------------------------------------------------------
    def runtime_addr(
        self, seg: int, off: int, module_base: int, image_base_pref: int
    ) -> int | None:
        segm = self.segments.get(seg)
        if segm is None:
            return None
        return module_base + (segm.pref_addr + off - image_base_pref)

    def resolve_symbol(
        self, name: str, module_base: int, image_base_pref: int
    ) -> int | None:
        """Resolve a public symbol (``Unit.Func`` or unique suffix) to VA."""
        key = name.strip().lower()
        hit = self.publics.get(key)
        if hit is None:
            suffix = "." + key
            candidates = [v for k, v in self.publics.items() if k.endswith(suffix)]
            if len(candidates) == 1:
                hit = candidates[0]
            else:
                return None
        seg, off, _orig = hit
        return self.runtime_addr(seg, off, module_base, image_base_pref)

    def resolve_line(
        self, filename: str, line: int, module_base: int, image_base_pref: int
    ) -> int | None:
        """Resolve file+line to the lowest runtime address for that line."""
        key = Path(filename).name.lower()
        addrs: list[int] = []
        for lno, seg, off in self.lines_by_file.get(key, []):
            if lno == line:
                addr = self.runtime_addr(seg, off, module_base, image_base_pref)
                if addr is not None:
                    addrs.append(addr)
        return min(addrs) if addrs else None

    def lookup_line(
        self, addr: int, module_base: int, image_base_pref: int
    ) -> tuple[str, int] | None:
        """Best (file, line) for a runtime address inside this module."""
        pref = addr - module_base + image_base_pref
        for seg_idx, segm in self.segments.items():
            if segm.pref_addr <= pref < segm.pref_addr + max(segm.size, 1):
                entries = self._seg_lines.get(seg_idx)
                if not entries:
                    return None
                keys = self._seg_line_keys.get(seg_idx)
                if keys is None:
                    keys = self._seg_line_keys[seg_idx] = [e[0] for e in entries]
                pos = bisect.bisect_right(keys, pref) - 1
                best: tuple[int, str, int] | None = entries[pos] if pos >= 0 else None
                if best is not None:
                    # Reject a line entry that belongs to an earlier unit than
                    # the one that owns this address (e.g. RTL code without
                    # line info was reported as the previous unit's last line).
                    rel = pref - segm.pref_addr
                    for lo, hi, owner in self.module_ranges.get(seg_idx, ()):
                        if lo <= rel < hi:
                            lmod = self._line_module.get(
                                (seg_idx, best[0] - segm.pref_addr))
                            if lmod and lmod.lower() != owner.lower():
                                return None
                            break
                    return best[1], best[2]
                return None
        return None

    def _segment_of(self, pref: int) -> tuple[int, MapSegment] | None:
        for seg_idx, segm in self.segments.items():
            if segm.pref_addr <= pref < segm.pref_addr + max(segm.size, 1):
                return seg_idx, segm
        return None

    def module_at(self, pref: int) -> str | None:
        """Unit that owns a preferred VA ('Detailed map of segments')."""
        found = self._segment_of(pref)
        if found is None:
            return None
        seg_idx, segm = found
        rel = pref - segm.pref_addr
        for lo, hi, name in self.module_ranges.get(seg_idx, ()):
            if lo <= rel < hi:
                return name
        return None

    def _public_at_or_below(self, pref: int) -> tuple[int, str] | None:
        found = self._segment_of(pref)
        if found is None:
            return None
        keys, names = self._seg_publics.get(found[0], ([], []))
        pos = bisect.bisect_right(keys, pref) - 1
        return (keys[pos], names[pos]) if pos >= 0 else None

    def nearest_public_pref(self, pref: int) -> int | None:
        """Preferred VA of the closest public at or below pref (same segment)."""
        hit = self._public_at_or_below(pref)
        return hit[0] if hit else None

    def nearest_public(
        self, addr: int, module_base: int, image_base_pref: int
    ) -> str | None:
        """Symbol label for an address.

        Only publics of the same segment and the same unit count: the
        program main block (.itext) has no public of its own, and the
        previous rule (closest .text public anywhere below) labelled it
        '<Program>.Finalization'.
        """
        pref = addr - module_base + image_base_pref
        hit = self._public_at_or_below(pref)
        owner = self.module_at(pref)
        if owner is None:
            return hit[1] if hit else None
        if hit is not None and hit[1].lower().startswith(owner.lower() + "."):
            return hit[1]
        found = self._segment_of(pref)
        if found is not None and found[1].name.startswith(".itext"):
            ep = self.entry_point_pref
            if ep is not None and self.module_at(ep) == owner:
                return f"{owner}.<main>"
            return f"{owner}.<initialization>"
        return owner


# ---------------------------------------------------------------------------
# Expression evaluator
# ---------------------------------------------------------------------------

class EvalError(Exception):
    pass


@dataclass
class Breakpoint:
    id: int
    kind: str  # soft | hw_exec | hw_write | hw_read
    address: int
    enabled: bool = True
    condition: str | None = None
    actions: list[dict[str, Any]] | None = None
    stop: bool = True
    size: int = 1  # hardware watchpoint size in bytes (1/2/4/8)
    label: str = ""
    hit_count: int = 0
    original_byte: int | None = None
    internal: bool = False
    slot: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "address": hex(self.address),
            "enabled": self.enabled,
            "condition": self.condition,
            "stop": self.stop,
            "size": self.size,
            "label": self.label,
            "hit_count": self.hit_count,
            "internal": self.internal,
        }


_TOKEN_RE = re.compile(
    r"(?P<num>0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)"
    r"|(?P<ident>[A-Za-z_@$][A-Za-z0-9_@$.:]*)"
    r"|(?P<op>==|!=|<=|>=|&&|\|\||<<|>>|[-+*/%<>&|^~!()\[\]])"
    r"|(?P<ws>\s+)"
    r"|(?P<bad>.)"
)

_CAST_SIZES = {"byte": 1, "word": 2, "dword": 4, "qword": 8}


class _EvalContext:
    """Register/memory/symbol access for the evaluator."""

    def __init__(self, engine: "Win32Debugger", tid: int):
        self.engine = engine
        self.tid = tid
        self._regs: dict[str, int] | None = None

    @property
    def regs(self) -> dict[str, int]:
        if self._regs is None:
            self._regs = self.engine.registers(self.tid)
        return self._regs

    def reg(self, name: str) -> int:
        key = name.lower()
        if key in self.regs:
            return self.regs[key]
        # Accept 32-bit register aliases on a 64-bit target and vice versa.
        alias = {
            "rip": "eip", "eip": "rip",
            "rsp": "esp", "esp": "rsp",
            "rbp": "ebp", "ebp": "rbp",
            "rflags": "eflags", "eflags": "rflags",
        }
        target = alias.get(key)
        if target and target in self.regs:
            val = self.regs[target]
            return val & 0xFFFFFFFF if key.startswith("e") else val
        raise EvalError(f"Unknown register: {name}")

    def var(self, name: str) -> int | None:
        return self.engine.resolve_tds_var(name, self.tid)

    def sym(self, name: str) -> int:
        addr = self.engine.resolve_symbol(name)
        if addr is None:
            addr = self.engine.resolve_tds_global_addr(name)
        if addr is None:
            raise EvalError(f"Unknown symbol: {name}")
        return addr

    def read_int(self, addr: int, size: int) -> int:
        return self.engine.read_int(addr, size)


class _ExprParser:
    """Recursive-descent parser/evaluator (values are unsigned ints)."""

    def __init__(self, text: str, ctx: _EvalContext, ptr_size: int):
        self.tokens: list[tuple[str, str]] = []
        for m in _TOKEN_RE.finditer(text):
            kind = m.lastgroup or ""
            if kind == "ws":
                continue
            if kind == "bad":
                raise EvalError(f"Unexpected character: {m.group()!r}")
            self.tokens.append((kind, m.group()))
        self.pos = 0
        self.ctx = ctx
        self.ptr_size = ptr_size

    # -- token helpers -------------------------------------------------------
    def _peek(self) -> tuple[str, str]:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return ("eof", "")

    def _next(self) -> tuple[str, str]:
        tok = self._peek()
        self.pos += 1
        return tok

    def _expect_op(self, op: str) -> None:
        kind, val = self._next()
        if val != op:
            raise EvalError(f"Expected '{op}', got '{val or 'end of expression'}'")

    def parse(self) -> int:
        # Register/memory state may change between tokens only via actions;
        # refresh the register snapshot once per top-level evaluation.
        self.ctx._regs = None
        val = self._parse_or()
        if self.pos != len(self.tokens):
            raise EvalError(f"Trailing tokens at '{self._peek()[1]}'")
        return val

    # -- grammar -------------------------------------------------------------
    def _binary_level(self, sub, ops: dict[str, Callable[[int, int], int]]) -> int:
        val = sub()
        while True:
            kind, txt = self._peek()
            if kind == "op" and txt in ops:
                self._next()
                rhs = sub()
                val = ops[txt](val, rhs)
            else:
                return val

    def _parse_or(self) -> int:
        return self._binary_level(
            self._parse_and, {"||": lambda a, b: 1 if (a or b) else 0}
        )

    def _parse_and(self) -> int:
        return self._binary_level(
            self._parse_cmp, {"&&": lambda a, b: 1 if (a and b) else 0}
        )

    def _parse_cmp(self) -> int:
        ops: dict[str, Callable[[int, int], int]] = {
            "==": lambda a, b: 1 if a == b else 0,
            "!=": lambda a, b: 1 if a != b else 0,
            "<": lambda a, b: 1 if a < b else 0,
            "<=": lambda a, b: 1 if a <= b else 0,
            ">": lambda a, b: 1 if a > b else 0,
            ">=": lambda a, b: 1 if a >= b else 0,
        }
        return self._binary_level(self._parse_bitor, ops)

    def _parse_bitor(self) -> int:
        return self._binary_level(self._parse_bitxor, {"|": lambda a, b: a | b})

    def _parse_bitxor(self) -> int:
        return self._binary_level(self._parse_bitand, {"^": lambda a, b: a ^ b})

    def _parse_bitand(self) -> int:
        return self._binary_level(self._parse_shift, {"&": lambda a, b: a & b})

    def _parse_shift(self) -> int:
        return self._binary_level(
            self._parse_add,
            {"<<": lambda a, b: a << (b & 63), ">>": lambda a, b: a >> (b & 63)},
        )

    def _parse_add(self) -> int:
        return self._binary_level(
            self._parse_mul, {"+": lambda a, b: a + b, "-": lambda a, b: a - b}
        )

    def _parse_mul(self) -> int:
        def div(a: int, b: int) -> int:
            if b == 0:
                raise EvalError("Division by zero")
            return a // b

        def mod(a: int, b: int) -> int:
            if b == 0:
                raise EvalError("Division by zero")
            return a % b

        return self._binary_level(self._parse_unary, {"*": lambda a, b: a * b, "/": div, "%": mod})

    def _parse_unary(self) -> int:
        kind, txt = self._peek()
        if kind == "op" and txt in ("-", "~", "!", "+", "*", "&"):
            self._next()
            if txt == "*" :
                addr = self._parse_unary()
                return self.ctx.read_int(addr, self.ptr_size)
            if txt == "&":
                k2, name = self._next()
                if k2 != "ident":
                    raise EvalError("'&' must be followed by a symbol name")
                return self.ctx.sym(name)
            val = self._parse_unary()
            if txt == "-":
                return -val
            if txt == "~":
                return ~val
            if txt == "!":
                return 0 if val else 1
            return val
        return self._parse_primary()

    def _parse_primary(self) -> int:
        kind, txt = self._next()
        if kind == "num":
            if txt.lower().startswith("0x"):
                return int(txt, 16)
            if txt.lower().startswith("0b"):
                return int(txt, 2)
            return int(txt, 10)
        if txt == "(":
            val = self._parse_or()
            self._expect_op(")")
            return val
        if kind == "ident":
            low = txt.lower()
            # Cast read: byte[expr] / word[expr] / dword[expr] / qword[expr]
            if low in _CAST_SIZES and self._peek()[1] == "[":
                self._next()
                addr = self._parse_or()
                self._expect_op("]")
                return self.ctx.read_int(addr, _CAST_SIZES[low])
            if low == "ptr" and self._peek()[1] == "[":
                self._next()
                addr = self._parse_or()
                self._expect_op("]")
                return self.ctx.read_int(addr, self.ptr_size)
            # Register wins over symbol (register names are unambiguous),
            # then TDS variables by name, then map symbols (addresses).
            try:
                return self.ctx.reg(txt)
            except EvalError:
                pass
            var_val = self.ctx.var(txt)
            if var_val is not None:
                return var_val
            return self.ctx.sym(txt)
        raise EvalError(f"Unexpected token: '{txt or 'end of expression'}'")


def evaluate_expression(text: str, ctx: _EvalContext, ptr_size: int) -> int:
    """Evaluate a debugger expression in the target's address space."""
    return _ExprParser(text, ctx, ptr_size).parse()


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

@dataclass
class _PendingEvent:
    pid: int
    tid: int
    code: int
    disposition: int = DBG_CONTINUE


@dataclass
class _ModuleRecord:
    name: str
    path: str
    base: int
    size: int


_DISPATCH_DEBUG = bool(os.environ.get("DELPHI_DISPATCH_DEBUG"))


class Win32Debugger:
    """Synchronous Win32 Debug API engine (one debug session at a time)."""

    def __init__(
        self,
        project_dir_resolver: Callable[[], Path] | None = None,
    ) -> None:
        self._project_dir_resolver = project_dir_resolver
        self._lock = threading.RLock()
        self.reset_session()
        # Dedicated single worker thread: every WaitForDebugEvent /
        # ContinueDebugEvent pair must stay on one OS thread.
        self._engine_tid: int | None = None
        self._engine_queue: Any = queue.Queue()
        _ready = threading.Event()

        def _engine_loop() -> None:
            self._engine_tid = threading.get_ident()
            _ready.set()
            while True:
                item = self._engine_queue.get()
                if item is None:
                    break
                fn, args, kwargs, done, box = item
                if _DISPATCH_DEBUG:
                    os.write(2, f"[disp] inst={id(self):#x} DEQUEUE "
                                f"tid={threading.get_ident()} "
                                f"fn={getattr(fn, '__name__', fn)}\n".encode())
                try:
                    box["result"] = fn(*args, **kwargs)
                except BaseException as exc:  # forwarded to the caller
                    box["exc"] = exc
                finally:
                    done.set()
                    if _DISPATCH_DEBUG:
                        os.write(2, f"[disp] inst={id(self):#x} DONE "
                                    f"tid={threading.get_ident()}\n".encode())

        self._engine_thread = threading.Thread(
            target=_engine_loop, name="win32dbg", daemon=True
        )
        self._engine_thread.start()
        _ready.wait(5.0)
        # Helper-thread pool for Wow64GetThreadContext calls, which
        # can block for seconds when the target thread is frozen
        # inside the WOW64 transition stub (see _fetch_wow64_context).
        self._ctx_jobs: Any = queue.Queue()
        self._ctx_helper: threading.Thread | None = None
        self._ctx_helper_lock = threading.Lock()

    def _run_on_engine_thread(self, fn, *args, **kwargs):
        """Run fn on the dedicated engine thread.

        WaitForDebugEvent/ContinueDebugEvent pairs must stay on one
        OS thread: continuing an event that was delivered to another
        thread intermittently fails with ERROR_INVALID_HANDLE for
        loader-stage events and wedges the target thread.
        """
        if self._engine_tid is None or threading.get_ident() == self._engine_tid:
            return fn(*args, **kwargs)
        done = threading.Event()
        box: dict[str, Any] = {}
        if _DISPATCH_DEBUG:
            os.write(2, f"[disp] inst={id(self):#x} ENQUEUE "
                        f"caller={threading.get_ident()} "
                        f"engine_tid={self._engine_tid} "
                        f"q={id(self._engine_queue):#x} "
                        f"fn={getattr(fn, '__name__', fn)}\n".encode())
        self._engine_queue.put((fn, args, kwargs, done, box))
        while not done.wait(5.0):
            if not self._engine_thread.is_alive():
                raise DebuggerError(
                    "engine thread died while dispatching "
                    f"{getattr(fn, '__name__', fn)}"
                )
        if "exc" in box:
            raise box["exc"]
        return box["result"]

    # -- session state -------------------------------------------------------
    def reset_session(self) -> None:
        self.process_handle: int | None = None
        self.pid: int | None = None
        self.main_tid: int | None = None
        self.current_tid: int | None = None
        self.exe_path: Path | None = None
        self.target32: bool = True
        self.image_base_pref: int = 0
        self.entry_rva: int = 0
        self.image_size: int = 0
        self.map: DelphiMap | None = None
        self.map_path: Path | None = None
        self.tds: TdsFile | None = None
        self.tds_path: Path | None = None
        self.modules: dict[int, _ModuleRecord] = {}
        self.threads: set[int] = set()
        self.breakpoints: dict[int, Breakpoint] = {}
        self._next_bp_id = 1
        self._soft_by_addr: dict[int, int] = {}
        self._hw_by_slot: dict[int, int] = {}
        # Recently deleted soft-breakpoint addresses. Their INT3 event
        # may already be queued in the kernel and surface after the
        # deletion (thread frozen past the INT3, byte already restored);
        # such stale events are passed over instead of stopping.
        self._deleted_soft: dict[int, float] = {}
        self._pending_fail_logged = False
        self._entry_bp_planted = False
        self.exited = False
        self.exit_code: int | None = None
        self.pending: _PendingEvent | None = None
        # tid -> {"bp_id": int|None, "hw_slot": int|None, "report_on_ss": bool}
        self._bp_step: dict[int, dict[str, Any]] = {}
        self._plain_step_tid: int | None = None
        self._interrupt_requested = False
        # True from launch/attach until the first real stop: loader
        # breakpoints in system DLLs (ntdll/wow64) are auto-continued
        # during this phase instead of being reported to the agent.
        self._startup_phase = False
        self._expect_attach_break = False
        self._run_active = False
        self._session_alive = False
        self.last_stop: dict[str, Any] | None = None
        self.events: deque[dict[str, Any]] = deque(maxlen=1000)

    # -- small helpers ---------------------------------------------------------
    @property
    def ptr_size(self) -> int:
        return 4 if self.target32 else 8

    def _log_event(self, kind: str, text: str) -> None:
        self.events.append(
            {"time": time.strftime("%H:%M:%S"), "kind": kind, "text": text}
        )

    def _require_session(self) -> None:
        if not self._session_alive or self.process_handle is None or self.pid is None:
            raise DebuggerError("No active debug session (debug_launch/debug_attach first)")

    def _project_dir(self, override: str | None = None) -> Path:
        if override:
            return Path(override)
        if self._project_dir_resolver is not None:
            return self._project_dir_resolver()
        return Path.cwd()

    def _main_module_base(self) -> int | None:
        if self.exe_path is None:
            return None
        rec = self.modules.get(self._exe_base_guess())
        return rec.base if rec else None

    def _exe_base_guess(self) -> int:
        # The main module record is keyed by base; find it by path instead.
        for base, rec in self.modules.items():
            if self.exe_path is not None and Path(rec.path).resolve() == self.exe_path.resolve():
                return base
        return 0

    def _find_main_module(self) -> _ModuleRecord | None:
        if self.exe_path is None:
            return None
        for rec in self.modules.values():
            try:
                if Path(rec.path).resolve() == self.exe_path.resolve():
                    return rec
            except OSError:
                continue
        return None

    # -- architecture / context ------------------------------------------------
    def _new_context(self):
        return CONTEXT32() if self.target32 else CONTEXT64()

    def _context_flags(self) -> int:
        return (_CTX_X86_FULL | _CTX_X86_DEBUG) if self.target32 else (
            _CTX_X64_FULL | _CTX_X64_DEBUG
        )

    def _ctx_fetch_loop(self) -> None:
        while True:
            kind, handle, ctx, done, box = self._ctx_jobs.get()
            if kind == "get":
                ok = Wow64GetThreadContext(handle, ctypes.byref(ctx))
            else:
                ok = Wow64SetThreadContext(handle, ctypes.byref(ctx))
            box["ok"] = ok != 0
            box["err"] = ctypes.get_last_error()
            done.set()

    def _fetch_wow64_context(self, handle: int, tid: int):
        """Fetch a WOW64 CONTEXT32 with a timeout.

        Wow64GetThreadContext can block for seconds (observed hang)
        when the target thread is frozen inside the WOW64 transition
        stub - single-step and loader events freeze the thread
        between 64-bit and 32-bit mode. Run the call on a helper
        thread; on timeout abandon that helper (daemon thread with a
        private context buffer; it rejoins the pool whenever the
        kernel call eventually returns) and retry once, then fail.
        """
        for _attempt in range(2):
            ctx = self._new_context()
            ctx.ContextFlags = self._context_flags()
            done = threading.Event()
            box: dict[str, Any] = {}
            with self._ctx_helper_lock:
                if self._ctx_helper is None or not self._ctx_helper.is_alive():
                    self._ctx_helper = threading.Thread(
                        target=self._ctx_fetch_loop, daemon=True, name="ctxfetch"
                    )
                    self._ctx_helper.start()
                helper = self._ctx_helper
            self._ctx_jobs.put(("get", handle, ctx, done, box))
            if done.wait(0.25):
                if box.get("ok"):
                    return ctx
                raise DebuggerError(
                    f"Wow64GetThreadContext tid={tid} failed: {box.get('err')}"
                )
            # Presumed blocked in the kernel call: abandon the helper
            # and retry with a fresh context buffer.
            with self._ctx_helper_lock:
                if self._ctx_helper is helper:
                    self._ctx_helper = None
        raise DebuggerError(f"Wow64GetThreadContext tid={tid} timed out")

    def _get_context(self, tid: int, suspend: bool = True):
        handle = OpenThread(
            THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME
            | THREAD_QUERY_INFORMATION,
            False, tid,
        )
        if not handle:
            raise DebuggerError(f"OpenThread({tid}) failed: {_win_error()}")
        try:
            if suspend:
                SuspendThread(handle)
            if self.target32 and ctypes.sizeof(ctypes.c_void_p) == 8:
                ctx = self._fetch_wow64_context(handle, tid)
            else:
                ctx = self._new_context()
                ctx.ContextFlags = self._context_flags()
                ok = GetThreadContext(handle, ctypes.byref(ctx))
                if not ok:
                    raise DebuggerError(
                        f"GetThreadContext tid={tid} failed: {_win_error()}"
                    )
            return ctx, handle
        except Exception as exc:
            self._log_event("exception", f"_get_context tid={tid} failed: {exc}")
            if suspend:
                ResumeThread(handle)
            _close(handle)
            raise

    def _release_context_thread(self, handle: int) -> None:
        ResumeThread(handle)
        _close(handle)

    def _set_context(self, handle: int, ctx) -> None:
        if self.target32 and ctypes.sizeof(ctypes.c_void_p) == 8:
            self._set_wow64_context(handle, ctx)
            return
        ok = SetThreadContext(handle, ctypes.byref(ctx))
        if not ok:
            raise DebuggerError(f"SetThreadContext failed: {_win_error()}")

    def _set_wow64_context(self, handle: int, ctx) -> None:
        """Wow64SetThreadContext with a timeout (see _fetch_wow64_context).

        Each attempt uses a private copy of the context buffer: a
        timed-out helper may still be reading its copy inside the
        kernel call. A timed-out attempt is abandoned (daemon helper)
        and retried once with identical values, so a late application
        by the abandoned call is harmless.
        """
        for _attempt in range(2):
            fresh = CONTEXT32()
            ctypes.memmove(ctypes.byref(fresh), ctypes.byref(ctx), ctypes.sizeof(ctx))
            done = threading.Event()
            box: dict[str, Any] = {}
            with self._ctx_helper_lock:
                if self._ctx_helper is None or not self._ctx_helper.is_alive():
                    self._ctx_helper = threading.Thread(
                        target=self._ctx_fetch_loop, daemon=True, name="ctxfetch"
                    )
                    self._ctx_helper.start()
                helper = self._ctx_helper
            self._ctx_jobs.put(("set", handle, fresh, done, box))
            if done.wait(0.25):
                if box.get("ok"):
                    return
                raise DebuggerError(
                    f"Wow64SetThreadContext failed: {box.get('err')}"
                )
            with self._ctx_helper_lock:
                if self._ctx_helper is helper:
                    self._ctx_helper = None
        raise DebuggerError("Wow64SetThreadContext timed out")

    def _ctx_ip(self, ctx) -> int:
        return int(ctx.Eip) if self.target32 else int(ctx.Rip)

    def _ctx_set_ip(self, ctx, value: int) -> None:
        if self.target32:
            ctx.Eip = value & 0xFFFFFFFF
        else:
            ctx.Rip = value & 0xFFFFFFFFFFFFFFFF

    def _ctx_sp(self, ctx) -> int:
        return int(ctx.Esp) if self.target32 else int(ctx.Rsp)

    def _ctx_bp(self, ctx) -> int:
        return int(ctx.Ebp) if self.target32 else int(ctx.Rbp)

    def _ctx_eflags(self, ctx) -> int:
        return int(ctx.EFlags)

    def _ctx_set_eflags_tf(self, ctx, on: bool) -> None:
        if on:
            ctx.EFlags = int(ctx.EFlags) | EFLAGS_TF
        else:
            ctx.EFlags = int(ctx.EFlags) & ~EFLAGS_TF

    def _ctx_register_dict(self, ctx) -> dict[str, int]:
        if self.target32:
            regs = {
                "eax": ctx.Eax, "ebx": ctx.Ebx, "ecx": ctx.Ecx, "edx": ctx.Edx,
                "esi": ctx.Esi, "edi": ctx.Edi, "ebp": ctx.Ebp, "esp": ctx.Esp,
                "eip": ctx.Eip, "eflags": ctx.EFlags,
                "cs": ctx.SegCs, "ds": ctx.SegDs, "es": ctx.SegEs,
                "fs": ctx.SegFs, "gs": ctx.SegGs, "ss": ctx.SegSs,
                "dr0": ctx.Dr0, "dr1": ctx.Dr1, "dr2": ctx.Dr2, "dr3": ctx.Dr3,
                "dr6": ctx.Dr6, "dr7": ctx.Dr7,
            }
            regs["rip"] = regs["eip"]
            regs["rsp"] = regs["esp"]
            regs["rbp"] = regs["ebp"]
            regs["rflags"] = regs["eflags"]
            return {k: int(v) for k, v in regs.items()}
        regs = {
            "rax": ctx.Rax, "rbx": ctx.Rbx, "rcx": ctx.Rcx, "rdx": ctx.Rdx,
            "rsi": ctx.Rsi, "rdi": ctx.Rdi, "rbp": ctx.Rbp, "rsp": ctx.Rsp,
            "rip": ctx.Rip, "eflags": ctx.EFlags,
            "cs": ctx.SegCs, "ds": ctx.SegDs, "es": ctx.SegEs,
            # gs used to be read from SegSs (see CONTEXT64) and ss was missing.
            "fs": ctx.SegFs, "gs": ctx.SegGs, "ss": ctx.SegSs,
            "dr0": ctx.Dr0, "dr1": ctx.Dr1, "dr2": ctx.Dr2, "dr3": ctx.Dr3,
            "dr6": ctx.Dr6, "dr7": ctx.Dr7,
        }
        for i in range(8, 16):
            regs[f"r{i}"] = int(getattr(ctx, f"R{i}"))
        low32 = {
            "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
            "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp", "eip": "rip",
        }
        for low, full in low32.items():
            regs[low] = int(regs[full]) & 0xFFFFFFFF
        regs["rflags"] = regs["eflags"]
        return {k: int(v) for k, v in regs.items()}

    def _ctx_set_register(self, ctx, name: str, value: int) -> None:
        key = name.lower()
        mask32 = 0xFFFFFFFF
        if self.target32:
            field = {
                "eax": "Eax", "ebx": "Ebx", "ecx": "Ecx", "edx": "Edx",
                "esi": "Esi", "edi": "Edi", "ebp": "Ebp", "esp": "Esp",
                "eip": "Eip", "rip": "Eip", "rsp": "Esp", "rbp": "Ebp",
                "eflags": "EFlags", "rflags": "EFlags",
                "dr0": "Dr0", "dr1": "Dr1", "dr2": "Dr2", "dr3": "Dr3",
                "dr6": "Dr6", "dr7": "Dr7",
            }
            fname = field.get(key)
            if fname is None:
                raise DebuggerError(f"Unknown register: {name}")
            setattr(ctx, fname, value & mask32)
            return
        field64 = {
            "rax": "Rax", "rbx": "Rbx", "rcx": "Rcx", "rdx": "Rdx",
            "rsi": "Rsi", "rdi": "Rdi", "rbp": "Rbp", "rsp": "Rsp", "rip": "Rip",
            "eflags": "EFlags", "rflags": "EFlags",
            "dr0": "Dr0", "dr1": "Dr1", "dr2": "Dr2", "dr3": "Dr3",
            "dr6": "Dr6", "dr7": "Dr7",
        }
        for i in range(8, 16):
            field64[f"r{i}"] = f"R{i}"
        low32 = {
            "eax": "Rax", "ebx": "Rbx", "ecx": "Rcx", "edx": "Rdx",
            "esi": "Rsi", "edi": "Rdi", "ebp": "Rbp", "esp": "Rsp", "eip": "Rip",
        }
        if key in low32:
            setattr(ctx, low32[key], value & mask32)
            return
        fname = field64.get(key)
        if fname is None:
            raise DebuggerError(f"Unknown register: {name}")
        setattr(ctx, fname, value & 0xFFFFFFFFFFFFFFFF)

    def registers(self, tid: int | None = None) -> dict[str, int]:
        """All registers of a thread (current stopped thread by default)."""
        self._require_session()
        use_tid = tid if tid is not None else self.current_tid
        if use_tid is None:
            raise DebuggerError("No current thread (process not stopped?)")
        ctx, handle = self._get_context(use_tid)
        try:
            return self._ctx_register_dict(ctx)
        finally:
            self._release_context_thread(handle)

    def set_register(self, name: str, value: int) -> dict[str, Any]:
        self._require_session()
        if self.current_tid is None:
            raise DebuggerError("No current thread (process not stopped?)")
        ctx, handle = self._get_context(self.current_tid)
        try:
            self._ctx_set_register(ctx, name, value)
            self._set_context(handle, ctx)
        finally:
            self._release_context_thread(handle)
        self._log_event("register", f"{name} = {hex(value)}")
        return {"register": name.lower(), "value": hex(value)}

    # -- memory ------------------------------------------------------------------
    def read_memory_bytes(self, addr: int, size: int) -> bytes:
        """Read exactly size bytes or raise DebuggerError."""
        self._require_session()
        buf = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        ok = ReadProcessMemory(
            self.process_handle, ctypes.c_void_p(addr), buf, size,
            ctypes.byref(read),
        )
        if not ok or read.value < size:
            raise DebuggerError(
                f"ReadProcessMemory(0x{addr:X}, {size}) failed: {_win_error()}"
            )
        return buf.raw[: size]

    def read_int(self, addr: int, size: int) -> int:
        data = self.read_memory_bytes(addr, size)
        return int.from_bytes(data, "little")

    def read_memory_partial(self, addr: int, size: int) -> list[tuple[int, bytes]]:
        """Read what is readable page-region by region.

        Returns [(offset, bytes)] chunks; gaps are simply absent so the
        caller can render unreadable ranges honestly.
        """
        chunks: list[tuple[int, bytes]] = []
        offset = 0
        while offset < size:
            remaining = size - offset
            buf = ctypes.create_string_buffer(min(remaining, 4096))
            read = ctypes.c_size_t(0)
            ok = ReadProcessMemory(
                self.process_handle, ctypes.c_void_p(addr + offset), buf,
                min(remaining, 4096), ctypes.byref(read),
            )
            if ok and read.value > 0:
                chunks.append((offset, buf.raw[: read.value]))
                offset += read.value
            else:
                # Skip one page and keep trying further ranges.
                offset += 4096
        return chunks

    def _write_memory_raw(self, addr: int, data: bytes) -> bool:
        src = ctypes.create_string_buffer(data, len(data))
        written = ctypes.c_size_t(0)
        ok = WriteProcessMemory(
            self.process_handle, ctypes.c_void_p(addr), src, len(data),
            ctypes.byref(written),
        )
        if not (ok and written.value >= len(data)):
            return False
        # Verify by reading back: a silently partial write (observed
        # under load as a stale 0xCC byte after breakpoint deletion)
        # must fall through to the protection-juggling path instead of
        # being treated as success.
        try:
            return self.read_memory_bytes(addr, len(data)) == data
        except DebuggerError:
            return False

    def write_memory_bytes(self, addr: int, data: bytes) -> None:
        """Write bytes to the target, lifting page protection if needed.

        The direct write is tried first: for WOW64 debuggees the
        VirtualProtectEx dance during loader initialisation proved
        harmful (target died with an access violation in SysWOW64
        ntdll), while a plain WriteProcessMemory of the breakpoint
        byte into .text works. Protection juggling remains as fallback
        for targets that reject the direct write.
        """
        self._require_session()
        if self._write_memory_raw(addr, data):
            return
        old_protect = wt.DWORD(0)
        region_ok = VirtualProtectEx(
            self.process_handle, ctypes.c_void_p(addr & ~0xFFF), len(data) + 0x1000,
            PAGE_EXECUTE_READWRITE, ctypes.byref(old_protect),
        )
        try:
            if not self._write_memory_raw(addr, data):
                raise DebuggerError(
                    f"WriteProcessMemory(0x{addr:X}) failed: {_win_error()}"
                )
        finally:
            if region_ok:
                restore = wt.DWORD(0)
                VirtualProtectEx(
                    self.process_handle, ctypes.c_void_p(addr & ~0xFFF),
                    len(data) + 0x1000, old_protect, ctypes.byref(restore),
                )
        FlushInstructionCache(
            self.process_handle, ctypes.c_void_p(addr), len(data)
        )

    # -- symbols / resolution ------------------------------------------------------
    def resolve_symbol(self, name: str) -> int | None:
        rec = self._find_main_module()
        if rec is None or self.map is None:
            return None
        return self.map.resolve_symbol(name, rec.base, self.image_base_pref)

    def _load_map(self) -> None:
        self.map = None
        self.map_path = None
        if self.exe_path is None:
            return
        candidate = self.exe_path.with_suffix(".map")
        if candidate.exists():
            try:
                self.map = DelphiMap.parse(candidate)
                self.map_path = candidate
                self._log_event("map", f"Loaded {candidate}")
            except Exception as exc:  # a broken map must not kill the session
                self._log_event("map", f"Failed to parse map {candidate}: {exc}")

    def _load_tds(self) -> None:
        self.tds = None
        self.tds_path = None
        if self.exe_path is None:
            return
        candidate = self.exe_path.with_suffix(".tds")
        if candidate.exists():
            try:
                self.tds = TdsFile.parse(
                    candidate.read_bytes(), ptr_size=self.ptr_size
                )
                self.tds_path = candidate
                self._log_event(
                    "tds", f"Loaded {candidate} ({len(self.tds.symbols)} symbols)"
                )
            except Exception as exc:  # a broken tds must not kill the session
                self._log_event("tds", f"Failed to parse tds {candidate}: {exc}")

    def _tds_global_addr(self, sym) -> int | None:
        if self.tds is None or self.map is None:
            return None
        rec = self._find_main_module()
        if rec is None:
            return None
        return self.map.runtime_addr(
            sym.seg, sym.offset, rec.base, self.image_base_pref
        )

    def _tds_current_proc(self, tid: int):
        """(stream, proc) TDS records for the thread's instruction pointer."""
        if self.tds is None or self.map is None:
            return None, None
        rec = self._find_main_module()
        if rec is None:
            return None, None
        try:
            regs = self.registers(tid)
        except DebuggerError:
            return None, None
        ip = regs["rip" if not self.target32 else "eip"]
        pref = ip - rec.base + self.image_base_pref
        segnum, off = None, 0
        for num, segm in self.map.segments.items():
            if segm.pref_addr <= pref < segm.pref_addr + max(segm.size, 1):
                segnum, off = num, pref - segm.pref_addr
                break
        if segnum is None:
            return None, None
        best = (None, None)
        for stream in self.tds.streams:
            proc = self.tds.proc_at(stream, segnum, off)
            if proc is not None and (
                best[1] is None or proc.offset > best[1].offset
            ):
                best = (stream, proc)
        if best[1] is not None:
            # TDS has no record for some procedures (e.g. generics); if a map
            # public starts after the chosen proc, ip is not inside it.
            segm = self.map.segments[segnum]
            pub = self.map.nearest_public_pref(pref)
            if pub is not None and pub > segm.pref_addr + best[1].offset:
                return None, None
        return best

    # CV register codes (x86): code -> (base register, mask, shift)
    _CV_REGS = {
        1: ("eax", 0xFF, 0), 2: ("ecx", 0xFF, 0), 3: ("edx", 0xFF, 0),
        4: ("ebx", 0xFF, 0), 5: ("eax", 0xFF00, 8), 6: ("ecx", 0xFF00, 8),
        7: ("edx", 0xFF00, 8), 8: ("ebx", 0xFF00, 8),
        9: ("eax", 0xFFFF, 0), 10: ("ecx", 0xFFFF, 0),
        11: ("edx", 0xFFFF, 0), 12: ("ebx", 0xFFFF, 0),
        13: ("esp", 0xFFFF, 0), 14: ("ebp", 0xFFFF, 0),
        15: ("esi", 0xFFFF, 0), 16: ("edi", 0xFFFF, 0),
        17: ("eax", 0xFFFFFFFF, 0), 18: ("ecx", 0xFFFFFFFF, 0),
        19: ("edx", 0xFFFFFFFF, 0), 20: ("ebx", 0xFFFFFFFF, 0),
        21: ("esp", 0xFFFFFFFF, 0), 22: ("ebp", 0xFFFFFFFF, 0),
        23: ("esi", 0xFFFFFFFF, 0), 24: ("edi", 0xFFFFFFFF, 0),
    }
    _CV_REG_NAMES = {
        17: "eax", 18: "ecx", 19: "edx", 20: "ebx",
        21: "esp", 22: "ebp", 23: "esi", 24: "edi",
    }

    def _reg_by_code(self, regs: dict[str, int], code: int) -> int | None:
        if not self.target32:
            return None
        spec = self._CV_REGS.get(code)
        if spec is None:
            return None
        base, mask, shift = spec
        val = regs.get(base)
        if val is None:
            return None
        return (val >> shift) & mask

    def _tds_decode_managed(self, ptr: int, kind: str) -> str | None:
        try:
            if ptr == 0:
                return ""
            ln = self.read_int(ptr - 4, 4)
            if ln > 1_000_000:
                return None
            if kind == "wide":
                raw = self.read_memory_bytes(ptr, ln)
                return raw.decode("utf-16-le", "replace")
            if kind == "ansi":
                return self.read_memory_bytes(ptr, ln).decode("latin1")
            raw = self.read_memory_bytes(ptr, ln * 2)
            return raw.decode("utf-16-le", "replace")
        except DebuggerError:
            return None

    def step_line(
        self, max_steps: int = 20000, timeout_s: float = 60.0, into: bool = False
    ) -> dict[str, Any]:
        """Step until the source line changes.

        Default is IDE F8: every CALL (project code included) runs to its
        return address. into=True is F7-like: enters procedures that have
        line info and only runs over calls without it.

        Returns the first stop whose mapped file:line differs from
        the starting line. Breakpoints, hardware hits and exceptions
        encountered along the way stop the walk immediately. Calls into
        code without line info (RTL, DLLs) are run to their return
        address instead of being single-stepped.
        """
        self._require_session()
        if self.current_tid is None:
            raise DebuggerError("No stopped thread to step from")
        self._require_stopped()
        start = self.last_stop or {}
        start_key = (start.get("file"), start.get("line"))
        if start.get("line") is None:
            info = self._annotate(start.get("address") or 0)
            start_key = (info.get("file"), info.get("line"))
        deadline = time.monotonic() + timeout_s
        stop: dict[str, Any] = {}
        for _ in range(max_steps):
            call_site = self._call_at_ip()
            if call_site is not None and not into:
                # F8: stepping into a project callee would stop on its
                # first line; run the whole call to its return address.
                stop = self._run_to_return(call_site[0], call_site[1], deadline)
                if stop.get("reason") != "step_into":
                    return stop
                key = (stop.get("file"), stop.get("line"))
                if stop.get("line") is not None and key != start_key:
                    return stop
                if time.monotonic() > deadline:
                    return stop
                continue
            stop = self.continue_run("step_into", 30.0)
            if stop.get("reason") != "step_into":
                return stop
            if call_site is not None and stop.get("line") is None:
                # Landed in a callee without line info. Single-stepping
                # it costs one debug event per instruction (seconds per
                # RTL call such as FileExists); run to the return
                # address with a temporary breakpoint instead.
                stop = self._run_to_return(call_site[0], call_site[1], deadline)
                if stop.get("reason") != "step_into":
                    return stop
            key = (stop.get("file"), stop.get("line"))
            if stop.get("line") is not None and key != start_key:
                return stop
            if time.monotonic() > deadline:
                return stop
        return stop

    def _call_at_ip(self) -> tuple[int, int] | None:
        """(return address, stack pointer) when the current instruction
        is a CALL, else None."""
        tid = self.current_tid
        if tid is None:
            return None
        try:
            regs = self.registers(tid)
        except DebuggerError:
            return None
        ip = regs["eip" if self.target32 else "rip"]
        decoded = self._disasm_one(ip)
        if decoded is None or decoded[0] != "call":
            return None
        return ip + decoded[1], regs["esp" if self.target32 else "rsp"]

    def _run_to_return(
        self, ret_addr: int, sp_at_call: int, deadline: float
    ) -> dict[str, Any]:
        """Continue until the thread is back at ret_addr in the calling
        frame; returns a step_into-shaped stop, or the stop that ended
        the run early (breakpoint, exception, exit, timeout)."""
        tid = self.current_tid
        with self._lock:
            user_bp = ret_addr in self._soft_by_addr
            temp = None if user_bp else self._insert_temp_soft_breakpoint(
                ret_addr, f"temp:step_line return 0x{ret_addr:X}"
            )
        try:
            for _ in range(1000):
                remaining = max(1.0, deadline - time.monotonic())
                stop = self.continue_run("continue", remaining)
                hit_ret = (
                    stop.get("reason") in ("step_completed", "breakpoint")
                    and stop.get("address") == hex(ret_addr)
                    and stop.get("tid") == tid
                )
                if not hit_ret:
                    return stop
                sp = self.registers(tid)["esp" if self.target32 else "rsp"]
                # A recursive call returning through the same address in
                # a deeper frame has a lower stack pointer: keep going.
                if sp >= sp_at_call or user_bp:
                    # Report a plain step: the temp breakpoint is internal.
                    stop = {k: v for k, v in stop.items() if k not in (
                        "breakpoint_id", "breakpoint_kind", "label", "hit_count")}
                    stop["reason"] = "step_into"
                    return stop
                with self._lock:
                    if ret_addr not in self._soft_by_addr:
                        temp = self._insert_temp_soft_breakpoint(
                            ret_addr, f"temp:step_line return 0x{ret_addr:X}"
                        )
            return stop
        finally:
            with self._lock:
                # The temp breakpoint is consumed when hit; remove it if
                # the run stopped somewhere else first.
                if temp is not None and temp.id in self.breakpoints:
                    self.breakpoints.pop(temp.id, None)
                    try:
                        self._remove_soft_bytes(temp)
                    except DebuggerError:
                        pass

    def _tds_read_string(self, slot_addr: int, kind: str) -> str | None:
        """Decode a Delphi string at slot_addr (managed: length i32 at
        ptr-4 in characters, WideString in bytes; short: inline)."""
        try:
            if kind == "short":
                ln = self.read_int(slot_addr, 1)
                if ln > 255:
                    return None
                return self.read_memory_bytes(slot_addr + 1, ln).decode("latin1")
            ptr = self.read_int(slot_addr, self.ptr_size)
        except DebuggerError:
            return None
        return self._tds_decode_managed(ptr, kind)

    def _tds_display_value(self, sym, regs: dict[str, int]):
        """JSON-ready value: decoded text for string variables,
        otherwise the raw integer (or None when unreadable)."""
        if self.tds is not None and sym.kind in ("global", "stackvar"):
            kind = self.tds.string_types.get(sym.type_idx)
            if kind is not None:
                addr = self._tds_var_addr(sym, regs)
                if addr is not None:
                    text = self._tds_read_string(addr, kind)
                    if text is not None:
                        return text
        if (
            self.tds is not None
            and sym.kind == "regvar"
            and sym.type_idx in self.tds.string_types
        ):
            kind = self.tds.string_types[sym.type_idx]
            if kind != "short":
                ptr = self._reg_by_code(regs, sym.reg_code)
                if ptr is not None:
                    text = self._tds_decode_managed(ptr, kind)
                    if text is not None:
                        return text
        return self._tds_read_var(sym, regs)

    def _tds_read_var(self, sym, regs: dict[str, int]) -> int | None:
        size = self.ptr_size
        if self.tds is not None:
            size = min(
                self.tds._CV_PRIMITIVE_SIZES.get(sym.type_idx, self.ptr_size), 8
            )
        if sym.kind == "stackvar":
            ebp = regs["rbp" if not self.target32 else "ebp"]
            try:
                return self.read_int(ebp + sym.ebp_offset, size)
            except DebuggerError:
                return None
        if sym.kind == "global":
            addr = self._tds_global_addr(sym)
            if addr is None:
                return None
            try:
                return self.read_int(addr, size)
            except DebuggerError:
                return None
        if sym.kind == "regvar":
            return self._reg_by_code(regs, sym.reg_code)
        return None

    def _tds_find_var(self, name: str, tid: int):
        """(symbol, proc) for a TDS variable name: current-procedure
        locals first, then globals. (None, proc) when not found."""
        if self.tds is None:
            return None, None
        key = name.lower()
        stream, proc = self._tds_current_proc(tid)
        if proc is not None:
            for var in self.tds.proc_vars(stream, proc):
                if var.name.lower() == key:
                    return var, proc
        for sym in self.tds.symbols:
            if sym.kind != "global":
                continue
            if sym.name.lower() == key or sym.name.lstrip("_").lower() == key:
                return sym, proc
        return None, proc

    def _tds_var_addr(self, sym, regs: dict[str, int]) -> int | None:
        """Address of the variable storage itself (for record bases)."""
        if sym.kind == "global":
            return self._tds_global_addr(sym)
        if sym.kind == "stackvar":
            return regs["rbp" if not self.target32 else "ebp"] + sym.ebp_offset
        return None

    def _tds_type_for_var(self, sym, proc):
        if self.tds is None:
            return None
        if sym is not None and sym.type_idx:
            found = self.tds.type_for_idx(sym.type_idx)
            if found is not None:
                return found
        if proc is not None:
            parts = proc.name.split("@")
            for seg in parts[1:-1]:
                found = self.tds.types_by_name.get(seg)
                if found is not None:
                    return found
            for i in range(len(parts) - 1, 0, -1):
                found = self.tds.types_by_name.get("@".join(parts[:i]))
                if found is not None:
                    return found
        return None

    def resolve_tds_var(self, name: str, tid: int) -> int | None:
        """Value of a TDS variable by name (dotted field access like
        ``Self.Field`` supported): current-procedure locals first,
        then globals. None when not a TDS variable."""
        if self.tds is None:
            return None
        if "." in name:
            return self._resolve_tds_dotted(name, tid)
        sym, _proc = self._tds_find_var(name, tid)
        if sym is None:
            return None
        val = self._tds_read_var(sym, self.registers(tid))
        if val is None and sym.kind == "regvar":
            raise EvalError(
                f"variable '{name}' is in a register "
                "(register location is not available from TDS)"
            )
        return val

    def _resolve_tds_dotted(self, name: str, tid: int) -> int | None:
        parts = name.split(".")
        sym, proc = self._tds_find_var(parts[0], tid)
        if sym is None:
            return None
        ttype = self._tds_type_for_var(sym, proc)
        if ttype is None:
            raise EvalError(
                f"No TDS type information to resolve field '{parts[1]}' "
                f"of '{parts[0]}'"
            )
        regs = self.registers(tid)
        # Class instances are pointers (skip the VMT slot); records
        # are addressed directly.
        if ttype.sub == 4:
            val = self._tds_read_var(sym, regs)
        else:
            val = self._tds_var_addr(sym, regs)
        if val is None:
            return None
        for field_name in parts[1:]:
            if ttype is None:
                raise EvalError(
                    f"No TDS type information to resolve field '{field_name}'"
                )
            member = next(
                (m for m in ttype.members
                 if m.name.lower() == field_name.lower()),
                None,
            )
            if member is None:
                raise EvalError(
                    f"Type {ttype.name} has no field '{field_name}'"
                )
            base_off = self.ptr_size if ttype.sub == 4 else 0
            try:
                val = self.read_int(val + base_off + member.offset, self.ptr_size)
            except DebuggerError as exc:
                raise EvalError(f"Cannot read field '{field_name}': {exc}")
            ttype = self.tds.type_for_idx(member.type_idx)
        return val

    def fields(
        self, base_name: str = "Self", tid: int | None = None
    ) -> dict[str, Any]:
        """Fields of a variable's object/record with live values."""
        self._require_session()
        use_tid = tid if tid is not None else self.current_tid
        if use_tid is None:
            raise DebuggerError("No stopped thread to read fields from")
        if self.tds is None:
            raise DebuggerError(
                "No .tds loaded (build with -VT / DCC_DebugInfoInTds)"
            )
        sym, proc = self._tds_find_var(base_name, use_tid)
        if sym is None:
            raise DebuggerError(f"Variable '{base_name}' not found in TDS symbols")
        if sym.kind == "regvar":
            raise DebuggerError(
                f"variable '{base_name}' is in a register "
                "(register location is not available from TDS)"
            )
        ttype = self._tds_type_for_var(sym, proc)
        if ttype is None:
            raise DebuggerError(
                f"No TDS type information for '{base_name}'"
            )
        regs = self.registers(use_tid)
        base_off = self.ptr_size if ttype.sub == 4 else 0
        obj = (
            self._tds_read_var(sym, regs)
            if ttype.sub == 4
            else self._tds_var_addr(sym, regs)
        )
        if obj is None:
            raise DebuggerError(f"Cannot read the address of '{base_name}'")
        out = []
        sizes = self.tds.member_sizes(ttype)
        for member, msize in zip(ttype.members, sizes):
            slot = obj + base_off + member.offset
            skind = self.tds.string_types.get(member.type_idx)
            text = self._tds_read_string(slot, skind) if skind else None
            if text is not None:
                value: Any = text
            else:
                # Read the member's own size: a pointer-sized read of a
                # Boolean/Byte field showed the neighbouring fields too.
                try:
                    value = hex(self.read_int(slot, msize))
                except DebuggerError:
                    value = None
            out.append({
                "name": member.name,
                "offset": hex(base_off + member.offset),
                "type_idx": hex(member.type_idx),
                "value": value,
            })
        return {"base": base_name, "type": ttype.name, "fields": out}

    def resolve_tds_global_addr(self, name: str) -> int | None:
        if self.tds is None:
            return None
        key = name.lower()
        for sym in self.tds.symbols:
            if sym.kind != "global":
                continue
            if sym.name.lower() == key or sym.name.lstrip("_").lower() == key:
                return self._tds_global_addr(sym)
        return None

    def variables(self, tid: int | None = None) -> dict[str, Any]:
        """Locals/params of the current procedure with live values."""
        self._require_session()
        use_tid = tid if tid is not None else self.current_tid
        if use_tid is None:
            raise DebuggerError("No stopped thread to read variables from")
        if self.tds is None:
            raise DebuggerError(
                "No .tds loaded (build with -VT / DCC_DebugInfoInTds)"
            )
        stream, proc = self._tds_current_proc(use_tid)
        if proc is None:
            raise DebuggerError(
                "No TDS procedure record for the current instruction pointer"
            )
        regs = self.registers(use_tid)
        out = []
        for var in self.tds.proc_vars(stream, proc):
            val = self._tds_display_value(var, regs)
            if var.kind == "stackvar":
                loc = f"ebp{var.ebp_offset:+d}"
            elif var.kind == "regvar":
                regname = self._CV_REG_NAMES.get(var.reg_code)
                loc = f"register {regname}" if regname else "register"
            else:
                loc = var.kind
            vtype = self.tds.type_for_idx(var.type_idx) if self.tds else None
            out.append({
                "name": var.name,
                "kind": var.kind,
                "location": loc,
                "type_idx": hex(var.type_idx),
                "type_name": vtype.name if vtype else None,
                "value": val if isinstance(val, str)
                else (hex(val) if val is not None else None),
            })
        return {"proc": proc.name, "tid": use_tid, "variables": out}

    def globals_list(
        self, pattern: str = "", limit: int = 100
    ) -> list[dict[str, Any]]:
        self._require_session()
        if self.tds is None:
            raise DebuggerError(
                "No .tds loaded (build with -VT / DCC_DebugInfoInTds)"
            )
        regs = self.registers(self.current_tid) if self.current_tid else {}
        out = []
        for sym in self.tds.symbols:
            if sym.kind != "global" or pattern.lower() not in sym.name.lower():
                continue
            addr = self._tds_global_addr(sym)
            val = self._tds_display_value(sym, regs) if addr is not None else None
            out.append({
                "name": sym.name,
                "address": hex(addr) if addr is not None else None,
                "type_idx": hex(sym.type_idx),
                "value": val if isinstance(val, str)
                else (hex(val) if val is not None else None),
            })
            if len(out) >= limit:
                break
        return out

    def find_procs(
        self, pattern: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Procedure symbols matching pattern (TDS procs first, then
        map publics), with runtime addresses in the main module."""
        self._require_session()
        seen: set[int] = set()
        out: list[dict[str, Any]] = []
        low = pattern.lower()

        def _add(name: str, addr: int | None) -> None:
            if addr is not None:
                if addr in seen:
                    return
                seen.add(addr)
            out.append({
                "name": name,
                "address": hex(addr) if addr is not None else None,
            })

        if self.tds is not None:
            for sym in self.tds.symbols:
                if sym.kind == "proc" and low in sym.name.lower():
                    _add(_demangle(sym.name), self._tds_global_addr(sym))
        main = self._find_main_module()
        if self.map is not None and main is not None:
            for key, (seg, off, orig) in self.map.publics.items():
                if low in key:
                    addr = self.map.runtime_addr(
                        seg, off, main.base, self.image_base_pref
                    )
                    _add(orig, addr)
        out.sort(key=lambda e: e["name"].lower())
        return out[:limit]

    def call_function(
        self,
        address: int | None = None,
        symbol: str | None = None,
        args: list | None = None,
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        """Call a function in the stopped debuggee on the current thread.

        Saves the thread context, sets up registers/stack per the
        target calling convention (Win32 register: EAX/EDX/ECX + stack
        args; Win64: RCX/RDX/R8/R9 + shadow space + stack), points RIP
        at the function with a sentinel INT3 page as return address,
        and runs until the sentinel hits. The original context is
        then restored, so debugging resumes where it stopped. If a
        user breakpoint or unhandled exception interrupts the call,
        the context is NOT restored and the result reports the stop.
        Arguments are ints/strings: {"string": "..."} allocates a
        UnicodeString buffer (freed on return - values retained by
        the callee will dangle).
        """
        if threading.get_ident() != self._engine_tid:
            return self._run_on_engine_thread(
                self.call_function, address, symbol, args, timeout_s
            )
        with self._lock:
            return self._call_function_inner(
                address, symbol, args or [], timeout_s
            )

    def _call_function_inner(
        self,
        address: int | None,
        symbol: str | None,
        args: list,
        timeout_s: float,
    ) -> dict[str, Any]:
        self._require_session()
        tid = self.current_tid
        if tid is None or self.pending is None or self.exited:
            raise DebuggerError(
                "debug_call requires a stopped thread "
                "(hit a breakpoint first)"
            )
        target = address
        if target is None:
            if not symbol:
                raise DebuggerError("address or symbol required")
            target = self.resolve_symbol(symbol)
            if target is None and self.tds is not None:
                for sym in self.tds.symbols:
                    if sym.kind != "proc":
                        continue
                    if (
                        sym.name.lower() == symbol.lower()
                        or _demangle(sym.name).lower() == symbol.lower()
                    ):
                        target = self._tds_global_addr(sym)
                        break
            if target is None:
                raise DebuggerError(f"Cannot resolve function: {symbol}")
        target = int(target)

        def alloc(size: int) -> int:
            base = VirtualAllocEx(
                self.process_handle, None, size,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE,
            )
            if not base:
                raise DebuggerError(f"VirtualAllocEx failed: {_win_error()}")
            return int(base)

        def free_all(addrs: list[int]) -> None:
            for a in addrs:
                VirtualFreeEx(
                    self.process_handle, ctypes.c_void_p(a), 0, MEM_RELEASE
                )

        allocs: list[int] = []
        ctx, handle = self._get_context(tid, suspend=False)
        saved = type(ctx)()
        ctypes.memmove(
            ctypes.byref(saved), ctypes.byref(ctx), ctypes.sizeof(ctx)
        )
        saved_stop = self.last_stop
        try:
            sentinel = alloc(4096)
            allocs.append(sentinel)
            self.write_memory_bytes(sentinel, b"\xcc")
            values: list[int] = []
            for a in args:
                if isinstance(a, dict) and "string" in a:
                    text = str(a["string"])
                    buf = alloc(8 + (len(text) + 1) * 2)
                    allocs.append(buf)
                    header = struct.pack("<II", 0xFFFFFFFF, len(text))
                    payload = header + text.encode("utf-16-le") + b"\x00\x00"
                    self.write_memory_bytes(buf, payload)
                    values.append(buf + 8)
                elif isinstance(a, dict) and "int" in a:
                    values.append(int(a["int"]))
                else:
                    values.append(int(a))
            if self.target32:
                stack_args = values[3:]
                new_esp = (int(ctx.Esp) - 4 * (len(stack_args) + 1)) & 0xFFFFFFFF
                self.write_memory_bytes(
                    new_esp, struct.pack("<I", sentinel & 0xFFFFFFFF)
                )
                for i, v in enumerate(stack_args):
                    self.write_memory_bytes(
                        new_esp + 4 + 4 * i, struct.pack("<I", v & 0xFFFFFFFF)
                    )
                if len(values) > 0:
                    ctx.Eax = values[0] & 0xFFFFFFFF
                if len(values) > 1:
                    ctx.Edx = values[1] & 0xFFFFFFFF
                if len(values) > 2:
                    ctx.Ecx = values[2] & 0xFFFFFFFF
                ctx.Esp = new_esp
            else:
                # At function entry [rsp] holds the return address,
                # the 32-byte shadow space follows at rsp+8, and stack
                # arguments start at rsp+40. Entry rsp must be 8 mod 16.
                stack_args = values[4:]
                new_rsp = (
                    (int(ctx.Rsp) - 40 - 8 * len(stack_args)) & ~0xF
                ) - 8
                self.write_memory_bytes(
                    new_rsp, struct.pack("<Q", sentinel)
                )
                for i, v in enumerate(stack_args):
                    self.write_memory_bytes(
                        new_rsp + 40 + 8 * i,
                        struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF),
                    )
                if len(values) > 0:
                    ctx.Rcx = values[0] & 0xFFFFFFFFFFFFFFFF
                if len(values) > 1:
                    ctx.Rdx = values[1] & 0xFFFFFFFFFFFFFFFF
                if len(values) > 2:
                    ctx.R8 = values[2] & 0xFFFFFFFFFFFFFFFF
                if len(values) > 3:
                    ctx.R9 = values[3] & 0xFFFFFFFFFFFFFFFF
                ctx.Rsp = new_rsp
            self._ctx_set_ip(ctx, target)
            # Clear any pending single-step state from pass-over prep:
            # the hijacked context replaces it wholesale.
            self._ctx_set_eflags_tf(ctx, False)
            self._bp_step.pop(tid, None)
            self._set_context(handle, ctx)
        except Exception:
            free_all(allocs)
            self._release_context_thread(handle)
            raise

        pend = self.pending
        self.pending = None
        if not self._try_continue(pend.pid, pend.tid, pend.disposition):
            self.pending = pend

        outcome: dict[str, Any] = {"outcome": "timeout"}
        deadline = time.monotonic() + timeout_s
        broke_in = False
        while True:
            now = time.monotonic()
            if now >= deadline and not broke_in:
                DebugBreakProcess(self.process_handle)
                broke_in = True
            evt = self._wait_event(100)
            if evt is None:
                if self.pending is not None:
                    self._continue_pending()
                if broke_in and now >= deadline + 5.0:
                    break
                continue
            code = int(evt.dwDebugEventCode)
            etid = int(evt.dwThreadId)
            if code == EXCEPTION_DEBUG_EVENT:
                self.threads.add(etid)
                exc = evt.u.Exception
                exc_code = int(exc.ExceptionRecord.ExceptionCode)
                exc_addr = int(exc.ExceptionRecord.ExceptionAddress or 0)
                if (
                    exc_code in (STATUS_BREAKPOINT, STATUS_WX86_BREAKPOINT)
                    and exc_addr == sentinel
                    and etid == tid
                ):
                    outcome = {"outcome": "returned"}
                    self.pending = _PendingEvent(
                        self.pid, etid, code, DBG_CONTINUE
                    )
                    break
                if exc_code in (STATUS_BREAKPOINT, STATUS_WX86_BREAKPOINT):
                    self.pending = _PendingEvent(
                        self.pid, etid, code, DBG_CONTINUE
                    )
                    if broke_in:
                        outcome = {"outcome": "timeout"}
                    else:
                        outcome = {
                            "outcome": "breakpoint",
                            "address": hex(exc_addr),
                        }
                        self.last_stop = self._make_stop(
                            "breakpoint", etid, exc_addr
                        )
                    break
                if exc_code in (STATUS_SINGLE_STEP, STATUS_WX86_SINGLE_STEP):
                    if not self._try_continue(self.pid, etid, DBG_CONTINUE):
                        self.pending = _PendingEvent(
                            self.pid, etid, code, DBG_CONTINUE
                        )
                    continue
                first = int(exc.dwFirstChance) != 0
                self._log_event(
                    "exception",
                    f"call: 0x{exc_code:08X} at 0x{exc_addr:X} "
                    f"first_chance={first}",
                )
                if first:
                    if not self._try_continue(self.pid, etid, DBG_CONTINUE):
                        self.pending = _PendingEvent(
                            self.pid, etid, code, DBG_CONTINUE
                        )
                    continue
                self.pending = _PendingEvent(
                    self.pid, etid, code, DBG_CONTINUE
                )
                outcome = {
                    "outcome": "exception",
                    "code": hex(exc_code),
                    "address": hex(exc_addr),
                }
                self.last_stop = self._make_stop("exception", etid, exc_addr)
                break
            if code == EXIT_PROCESS_DEBUG_EVENT:
                outcome = {"outcome": "exited"}
                break
            self._handle_non_exception_event(evt)

        result_val: int | None = None
        if outcome["outcome"] in ("returned", "timeout"):
            try:
                regs_now = self.registers(tid)
                result_val = regs_now.get("rax" if not self.target32 else "eax")
            except DebuggerError:
                pass
            try:
                self._set_context(handle, saved)
                self.current_tid = tid
                self.last_stop = saved_stop
            except DebuggerError as exc:
                self._log_event(
                    "exception", f"call context restore failed: {exc}"
                )
            free_all(allocs)
        self._release_context_thread(handle)
        return {
            "target": hex(target),
            **outcome,
            "result": hex(result_val) if result_val is not None else None,
        }

    def _annotate(self, addr: int) -> dict[str, Any]:
        """Module + offset, symbol and file:line for an address."""
        info: dict[str, Any] = {"address": hex(addr)}
        rec: _ModuleRecord | None = None
        for cand in self.modules.values():
            if cand.base <= addr < cand.base + max(cand.size, 1):
                rec = cand
                break
        if rec is None:
            return info
        info["module"] = rec.name
        info["offset"] = hex(addr - rec.base)
        main = self._find_main_module()
        if self.map is not None and main is not None and rec.base == main.base:
            line = self.map.lookup_line(addr, rec.base, self.image_base_pref)
            if line is not None:
                info["file"] = line[0]
                info["line"] = line[1]
            sym = self.map.nearest_public(addr, rec.base, self.image_base_pref)
            if sym:
                info["symbol"] = sym
        return info

    # -- session lifecycle ---------------------------------------------------------
    def _detect_arch(self, exe: Path, process_handle: int) -> None:
        machine, image_base, size_of_image, entry_rva = parse_pe_info(exe)
        self.image_base_pref = image_base
        self.image_size: int = size_of_image
        self.entry_rva = entry_rva
        if machine == IMAGE_FILE_MACHINE_I386:
            self.target32 = True
        elif machine == IMAGE_FILE_MACHINE_AMD64:
            self.target32 = False
        else:
            # Prefer the OS-reported machine for exotic targets (ARM etc.).
            proc_machine = wt.WORD(0)
            native = wt.WORD(0)
            if IsWow64Process2(process_handle, ctypes.byref(proc_machine), ctypes.byref(native)):
                self.target32 = proc_machine.value == IMAGE_FILE_MACHINE_I386
            else:
                self.target32 = True

    def launch(
        self,
        exe_path: str | None = None,
        args: list[str] | None = None,
        workdir: str | None = None,
    ) -> dict[str, Any]:
        if threading.get_ident() != self._engine_tid:
            return self._run_on_engine_thread(self.launch, exe_path, args, workdir)
        with self._lock:
            if self._session_alive:
                raise DebuggerError("A debug session is already active")
            self.reset_session()
            exe = self._resolve_exe(exe_path, workdir)
            # list2cmdline applies the MSVCRT rules (embedded quotes,
            # trailing backslashes); naive quoting broke such arguments.
            cmdline = subprocess.list2cmdline([str(exe)] + [str(a) for a in (args or [])])
            cmd_buffer = ctypes.create_unicode_buffer(cmdline)
            startup = STARTUPINFOW()
            startup.cb = ctypes.sizeof(startup)
            proc_info = PROCESS_INFORMATION()
            cwd = str(self._project_dir(workdir))
            ok = CreateProcessW(
                None, cmd_buffer, None, None, False,
                DEBUG_PROCESS | CREATE_NEW_CONSOLE, None, cwd,
                ctypes.byref(startup), ctypes.byref(proc_info),
            )
            if not ok:
                raise DebuggerError(f"CreateProcess({exe}) failed: {_win_error()}")
            self.process_handle = int(proc_info.hProcess or 0)
            self.pid = int(proc_info.dwProcessId)
            self.main_tid = int(proc_info.dwThreadId)
            self.current_tid = self.main_tid
            self.exe_path = exe.resolve()
            _close(int(proc_info.hThread or 0))
            self._session_alive = True
            self._detect_arch(self.exe_path, self.process_handle)
            self._load_map()
            self._load_tds()
            self._log_event("launch", f"Launched {self.exe_path} pid={self.pid}")
            self._startup_phase = True
            try:
                stop = self._run_until_stop("load", timeout_s=30.0)
            except BaseException:
                # Do not leave a frozen, debugger-owned process behind.
                handle = self.process_handle
                if handle:
                    TerminateProcess(handle, 1)
                self.reset_session()
                _close(handle)
                raise
            return self.status(extra_stop=stop)

    def attach(self, pid: int) -> dict[str, Any]:
        if threading.get_ident() != self._engine_tid:
            return self._run_on_engine_thread(self.attach, pid)
        with self._lock:
            if self._session_alive:
                raise DebuggerError("A debug session is already active")
            self.reset_session()
            handle = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
            if not handle:
                raise DebuggerError(
                    f"OpenProcess(pid={pid}) failed: {_win_error()} "
                    "(same-user or_admin target required)"
                )
            self.process_handle = int(handle)
            self.pid = pid
            name_buf = ctypes.create_unicode_buffer(1024)
            name_len = wt.DWORD(1024)
            exe = Path(self.exe_path_str(pid))
            self.exe_path = exe
            self._detect_arch(exe, self.process_handle)
            self._load_map()
            self._load_tds()
            if not DebugActiveProcess(pid):
                _close(self.process_handle)
                self.reset_session()
                raise DebuggerError(f"DebugActiveProcess(pid={pid}) failed: {_win_error()}")
            self._session_alive = True
            self._log_event("attach", f"Attached to pid={pid} ({exe.name})")
            # Drain load/thread events, then force a deterministic stop.
            self._startup_phase = True
            self._drain_events(idle_s=0.3, max_s=5.0)
            self._expect_attach_break = True
            DebugBreakProcess(self.process_handle)
            stop = self._run_until_stop("continue", timeout_s=15.0)
            return self.status(extra_stop=stop)

    def exe_path_str(self, pid: int) -> str:
        buf = ctypes.create_unicode_buffer(1024)
        length = wt.DWORD(1024)
        if QueryFullProcessImageNameW(
            self.process_handle, 0, buf, ctypes.byref(length)
        ):
            return buf.value
        raise DebuggerError(f"QueryFullProcessImageNameW failed: {_win_error()}")

    def _wake_blocked_run(self) -> None:
        """Break into the target if a run loop is blocked holding the
        engine lock, so detach/terminate can acquire it instead of
        deadlocking behind a never-returning debug_continue."""
        if self._run_active and self._session_alive and self.process_handle:
            self._interrupt_requested = True
            DebugBreakProcess(self.process_handle)

    def detach(self) -> dict[str, Any]:
        self._wake_blocked_run()
        # ContinueDebugEvent/DebugActiveProcessStop must come from the
        # thread that owns the debug session (the engine thread).
        return self._run_on_engine_thread(self._detach_on_engine)

    def _detach_on_engine(self) -> dict[str, Any]:
        with self._lock:
            if not self._session_alive:
                return {"state": "no_session"}
            # Restore original bytes/clear DRs while targets are stopped,
            # then continue the pending event so nothing stays suspended.
            try:
                for bp in list(self.breakpoints.values()):
                    if bp.kind == "soft" and bp.original_byte is not None:
                        try:
                            self._write_byte_raw(bp.address, bp.original_byte)
                        except DebuggerError:
                            pass
                self._apply_hw_to_all_threads(clear=True)
            except Exception:
                pass
            # A thread stopped mid-step still has TF set; after detach the
            # single-step trap would be unhandled and kill the process.
            for tid in list(self.threads):
                try:
                    ctx, handle = self._get_context(tid, suspend=False)
                except DebuggerError:
                    continue
                try:
                    if self._ctx_eflags(ctx) & EFLAGS_TF:
                        self._ctx_set_eflags_tf(ctx, False)
                        self._set_context(handle, ctx)
                except DebuggerError:
                    pass
                finally:
                    self._release_context_thread(handle)
            if self.pending is not None:
                ContinueDebugEvent(
                    self.pending.pid, self.pending.tid, DBG_CONTINUE
                )
                self.pending = None
            if self.pid is not None:
                DebugActiveProcessStop(self.pid)
            self._log_event("detach", "Detached")
            handle = self.process_handle
            self.reset_session()
            _close(handle)
            return {"state": "no_session", "detached": True}

    def terminate(self) -> dict[str, Any]:
        self._wake_blocked_run()
        return self._run_on_engine_thread(self._terminate_on_engine)

    def _terminate_on_engine(self) -> dict[str, Any]:
        with self._lock:
            if not self._session_alive or self.process_handle is None:
                return {"state": "no_session"}
            TerminateProcess(self.process_handle, 1)
            # The process only finishes dying once its pending debug
            # events are continued; otherwise it lingers (exe locked,
            # next compile fails) until the server exits.
            self._continue_pending(DBG_CONTINUE)
            if not self.exited:
                self._drain_events(idle_s=1.0, max_s=5.0)
            self._log_event("terminate", "Target terminated")
            handle = self.process_handle
            self.reset_session()
            _close(handle)
            return {"state": "no_session", "terminated": True}

    def interrupt(self) -> dict[str, Any]:
        self._require_session()
        self._interrupt_requested = True
        if self.process_handle is not None:
            # Wake a blocked _run_until_stop with a breakpoint exception.
            DebugBreakProcess(self.process_handle)
        return {"interrupt_requested": True}

    # -- exe resolution --------------------------------------------------------------
    def _resolve_exe(self, exe_path: str | None, workdir: str | None) -> Path:
        if exe_path:
            p = Path(exe_path)
            if not p.is_absolute():
                p = self._project_dir(workdir) / p
            if not p.exists():
                raise DebuggerError(f"Executable not found: {p}")
            return p
        base = self._project_dir(workdir)
        # Prefer the exe matching a .dproj/.dpr stem in the project folder.
        stems: list[str] = []
        for pattern in ("*.dproj", "*.dpr"):
            for proj in sorted(base.glob(pattern)):
                stems.append(proj.stem)
        for stem in stems:
            cand = base / f"{stem}.exe"
            if cand.exists():
                return cand
        exes = sorted(
            (p for p in base.glob("*.exe") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        # Walk one level down (Win32\Debug\ style layouts) before giving up.
        if not exes:
            exes = sorted(
                (p for p in base.rglob("*.exe") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        if not exes:
            raise DebuggerError(
                f"No .exe found in {base}; pass exe_path explicitly"
            )
        return exes[0]

    # -- raw byte / hardware breakpoint plumbing --------------------------------------
    def _read_byte_raw(self, addr: int) -> int:
        return self.read_int(addr, 1)

    def _write_byte_raw(self, addr: int, value: int) -> None:
        self.write_memory_bytes(addr, bytes([value & 0xFF]))

    def _dr7_set_slot(self, dr7: int, slot: int, bp: Breakpoint, enable: bool) -> int:
        bit = 1 << (slot * 2)  # local enable bit (bit 1 is global; we use local)
        len_bits = {1: 0b00, 2: 0b01, 4: 0b11, 8: 0b10}[bp.size]
        rw_bits = {"hw_exec": 0b00, "hw_write": 0b01, "hw_read": 0b11}[bp.kind]
        shift = 16 + slot * 4
        dr7 &= ~(0b11 << shift)
        dr7 |= (rw_bits << shift) | (len_bits << (shift + 2))
        if enable:
            dr7 |= bit
        else:
            dr7 &= ~bit
        return dr7

    def _apply_hw_to_thread(self, tid: int, clear: bool = False) -> None:
        try:
            ctx, handle = self._get_context(tid)
        except DebuggerError:
            return
        try:
            dr7 = int(ctx.Dr7)
            for slot in range(4):
                if clear:
                    dr7 &= ~(1 << (slot * 2))
                    setattr(ctx, f"Dr{slot}", 0)
                else:
                    bp_id = self._hw_by_slot.get(slot)
                    bp = self.breakpoints.get(bp_id) if bp_id is not None else None
                    if bp is not None and bp.enabled:
                        setattr(ctx, f"Dr{slot}", bp.address)
                        dr7 = self._dr7_set_slot(dr7, slot, bp, True)
                    else:
                        dr7 &= ~(1 << (slot * 2))
            ctx.Dr7 = dr7 & (0xFFFFFFFF if self.target32 else 0xFFFFFFFFFFFFFFFF)
            self._set_context(handle, ctx)
        except DebuggerError as exc:
            self._log_event(
                "hw_breakpoint", f"WARNING: apply HW to tid={tid} failed: {exc}"
            )
        finally:
            self._release_context_thread(handle)

    def _apply_hw_to_all_threads(self, clear: bool = False) -> None:
        for tid in list(self.threads):
            self._apply_hw_to_thread(tid, clear=clear)

    def _set_hw_slot_for_thread(self, tid: int, slot: int, enable: bool) -> None:
        bp_id = self._hw_by_slot.get(slot)
        bp = self.breakpoints.get(bp_id) if bp_id is not None else None
        if bp is None:
            return
        ctx, handle = self._get_context(tid)
        try:
            dr7 = self._dr7_set_slot(int(ctx.Dr7), slot, bp, enable)
            ctx.Dr7 = dr7 & (0xFFFFFFFF if self.target32 else 0xFFFFFFFFFFFFFFFF)
            self._set_context(handle, ctx)
        finally:
            self._release_context_thread(handle)

    # -- breakpoints ---------------------------------------------------------------------
    def set_breakpoint(
        self,
        address: int | None = None,
        symbol: str | None = None,
        file: str | None = None,
        line: int | None = None,
        kind: str = "soft",
        size: int | None = None,
        condition: str | None = None,
        stop: bool = True,
        actions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._require_session()
            self.refresh_modules()
            addr: int | None = None
            label = ""
            if address is not None:
                addr = int(address)
                label = f"0x{addr:X}"
            elif symbol is not None:
                addr = self.resolve_symbol(symbol)
                if addr is None:
                    raise DebuggerError(
                        f"Symbol '{symbol}' not found in map "
                        f"({self.map_path}); build with a detailed map "
                        "(-GD -M / DCC_MapFile=3)"
                    )
                label = symbol
            elif file is not None and line is not None:
                rec = self._find_main_module()
                if rec is None or self.map is None:
                    raise DebuggerError("Main module/map not available")
                addr = self.map.resolve_line(
                    file, int(line), rec.base, self.image_base_pref
                )
                if addr is None:
                    raise DebuggerError(
                        f"No code mapped for {file}({line}) in {self.map_path}"
                    )
                label = f"{Path(file).name}({line})"
            else:
                raise DebuggerError(
                    "One of address, symbol or file+line is required"
                )

            kind = (kind or "soft").lower()
            if kind not in ("soft", "hw_exec", "hw_write", "hw_read"):
                raise DebuggerError(f"Unsupported breakpoint kind: {kind}")
            bp_size = int(size) if size else 1
            if kind != "soft" and bp_size not in (1, 2, 4, 8):
                raise DebuggerError("Hardware breakpoint size must be 1, 2, 4 or 8")

            bp = Breakpoint(
                id=self._next_bp_id,
                kind=kind,
                address=addr,
                condition=condition,
                actions=actions,
                stop=stop,
                size=bp_size,
                label=label,
            )
            self._next_bp_id += 1

            if kind == "soft":
                if addr in self._soft_by_addr:
                    raise DebuggerError(f"Software breakpoint already set at 0x{addr:X}")
                bp.original_byte = self._read_byte_raw(addr)
                self._write_byte_raw(addr, 0xCC)
                self._soft_by_addr[addr] = bp.id
            else:
                free_slot = next(
                    (s for s in range(4) if s not in self._hw_by_slot), None
                )
                if free_slot is None:
                    raise DebuggerError(
                        "All 4 hardware debug registers (DR0-DR3) are in use"
                    )
                bp.slot = free_slot
                self.breakpoints[bp.id] = bp
                self._hw_by_slot[free_slot] = bp.id
                self._apply_hw_to_all_threads()
            self.breakpoints[bp.id] = bp
            self._log_event("breakpoint", f"Set {kind} bp#{bp.id} at {label} 0x{addr:X}")
            return bp.to_dict()

    def _plant_entry_breakpoint(self) -> bool:
        """Plant a temporary breakpoint at the module entry point.

        Used as the launch stop instead of holding a loader-stage
        debug event across tool calls (continuing such an event later
        intermittently fails permanently). Returns True when planted.
        """
        self._entry_bp_planted = True
        rec = self._find_main_module()
        if rec is None or not self.entry_rva:
            return False
        addr = rec.base + self.entry_rva
        try:
            info = self.set_breakpoint(address=addr)
        except DebuggerError:
            return False
        bp = self.breakpoints.get(info.get("id"))
        if bp is None:
            return False
        bp.label = "__entry__"
        return True

    def _insert_temp_soft_breakpoint(self, addr: int, label: str) -> Breakpoint:
        bp = Breakpoint(
            id=self._next_bp_id, kind="soft", address=addr,
            label=label, internal=True,
        )
        self._next_bp_id += 1
        bp.original_byte = self._read_byte_raw(addr)
        self._write_byte_raw(addr, 0xCC)
        self._soft_by_addr[addr] = bp.id
        self.breakpoints[bp.id] = bp
        return bp

    def _add_deleted_soft(self, addr: int) -> None:
        now = time.monotonic()
        stale = [a for a, t in self._deleted_soft.items() if now - t > 60]
        for a in stale:
            del self._deleted_soft[a]
        self._deleted_soft[addr] = now

    def _remove_soft_bytes(self, bp: Breakpoint) -> None:
        if bp.kind == "soft":
            self._add_deleted_soft(bp.address)
        if bp.kind == "soft" and bp.original_byte is not None:
            try:
                self._write_byte_raw(bp.address, bp.original_byte)
            except DebuggerError as exc:
                # Never swallow this silently: a stale 0xCC byte would
                # resurrect as a phantom breakpoint later.
                self._log_event(
                    "breakpoint",
                    f"WARNING: failed to restore byte at 0x{bp.address:X}: {exc}",
                )
        self._soft_by_addr.pop(bp.address, None)

    def delete_breakpoint(self, bp_id: int) -> dict[str, Any]:
        with self._lock:
            self._require_session()
            bp = self.breakpoints.pop(bp_id, None)
            if bp is None:
                raise DebuggerError(f"Breakpoint #{bp_id} not found")
            if bp.kind == "soft":
                self._remove_soft_bytes(bp)
            elif bp.slot is not None:
                self._hw_by_slot.pop(bp.slot, None)
                self._apply_hw_to_all_threads()
            self._log_event("breakpoint", f"Deleted bp#{bp_id}")
            return {"deleted": bp_id}

    def set_breakpoint_enabled(self, bp_id: int, enabled: bool) -> dict[str, Any]:
        with self._lock:
            self._require_session()
            bp = self.breakpoints.get(bp_id)
            if bp is None:
                raise DebuggerError(f"Breakpoint #{bp_id} not found")
            bp.enabled = enabled
            if bp.kind == "soft":
                if enabled:
                    if bp.original_byte is None:
                        bp.original_byte = self._read_byte_raw(bp.address)
                    # Restore INT3 (byte may currently be the original if
                    # we are stopped on it; writing 0xCC under our own IP
                    # is still correct - hit logic adjusts IP-1).
                    self._write_byte_raw(bp.address, 0xCC)
                    self._soft_by_addr[bp.address] = bp.id
                else:
                    self._add_deleted_soft(bp.address)
                    self._soft_by_addr.pop(bp.address, None)
                    if bp.original_byte is not None:
                        self._write_byte_raw(bp.address, bp.original_byte)
            else:
                self._apply_hw_to_all_threads()
            return bp.to_dict()

    def list_breakpoints(self) -> list[dict[str, Any]]:
        return [bp.to_dict() for bp in sorted(self.breakpoints.values(), key=lambda b: b.id)]

    # -- condition / actions ---------------------------------------------------------------
    def _evaluate(self, expr: str, tid: int) -> int:
        ctx = _EvalContext(self, tid)
        return evaluate_expression(expr, ctx, self.ptr_size)

    def _run_actions(
        self, bp: Breakpoint, tid: int
    ) -> list[str]:
        notes: list[str] = []
        for action in bp.actions or []:
            try:
                if "log" in action:
                    val = self._evaluate(str(action["log"]), tid)
                    notes.append(f"{action['log']} = {val} (0x{val:X})")
                if "set_register" in action:
                    for reg_name, expr in dict(action["set_register"]).items():
                        val = self._evaluate(str(expr), tid)
                        self.set_register(str(reg_name), val)
                        notes.append(f"set {reg_name} = 0x{val:X}")
                if "write_memory" in action:
                    spec = dict(action["write_memory"])
                    addr = self._evaluate(str(spec["address"]), tid)
                    data = bytes.fromhex(str(spec["data_hex"]))
                    self.write_memory_bytes(addr, data)
                    notes.append(f"wrote {len(data)} bytes at 0x{addr:X}")
            except DebuggerError as exc:
                notes.append(f"action failed: {exc}")
            except EvalError as exc:
                notes.append(f"action eval failed: {exc}")
        return notes

    def _condition_passes(self, bp: Breakpoint, tid: int) -> tuple[bool, str]:
        if not bp.condition:
            return True, ""
        if bp.condition.strip() == "":
            return True, ""
        try:
            val = self._evaluate(bp.condition, tid)
            return val != 0, f"condition '{bp.condition}' = {val}"
        except (EvalError, DebuggerError) as exc:
            return False, f"condition '{bp.condition}' evaluation failed: {exc}"

    # -- disassembly ---------------------------------------------------------------------
    def disassemble(
        self, addr: int | None = None, symbol: str | None = None,
        count: int = 10, tid: int | None = None,
    ) -> dict[str, Any]:
        if not _HAS_CAPSTONE:
            raise DebuggerError("capstone is not installed")
        if addr is None and symbol is not None:
            resolved = self.resolve_symbol(symbol)
            if resolved is None:
                raise DebuggerError(f"Symbol not found: {symbol}")
            addr = resolved
        if addr is None:
            use_tid = tid if tid is not None else self.current_tid
            if use_tid is None:
                raise DebuggerError("No address given and no stopped thread")
            addr = self.registers(use_tid)["rip" if not self.target32 else "eip"]
        data = self.read_memory_bytes(int(addr), min(count * 16, 256))
        mode = CS_MODE_32 if self.target32 else CS_MODE_64
        md = Cs(CS_ARCH_X86, mode)
        lines: list[str] = []
        for insn in md.disasm(data, int(addr)):
            if len(lines) >= count:
                break
            hexbytes = " ".join(f"{b:02X}" for b in insn.bytes)
            lines.append(f"0x{insn.address:X}: {hexbytes:<24} {insn.mnemonic} {insn.op_str}")
        return {"address": hex(int(addr)), "instructions": lines}

    def _disasm_one(self, addr: int) -> tuple[str, int] | None:
        """Return (mnemonic, length) of the instruction at addr, or None."""
        if not _HAS_CAPSTONE:
            return None
        try:
            data = self.read_memory_bytes(addr, 16)
        except DebuggerError:
            return None
        mode = CS_MODE_32 if self.target32 else CS_MODE_64
        md = Cs(CS_ARCH_X86, mode)
        for insn in md.disasm(data, addr):
            return insn.mnemonic, insn.size
        return None

    # -- threads / modules / stack ---------------------------------------------------------
    def refresh_modules(self) -> dict[int, _ModuleRecord]:
        if not self._session_alive or self.process_handle is None or self.exited:
            return self.modules
        arr = (ctypes.c_void_p * 1024)()
        needed = wt.DWORD(0)
        if EnumProcessModulesEx(
            self.process_handle, arr, ctypes.sizeof(arr),
            ctypes.byref(needed), LIST_MODULES_ALL,
        ):
            count = needed.value // ctypes.sizeof(ctypes.c_void_p)
            found: dict[int, _ModuleRecord] = {}
            for i in range(min(count, 1024)):
                hmod = arr[i]
                info = MODULEINFO()
                if not GetModuleInformation(
                    self.process_handle, hmod, ctypes.byref(info), ctypes.sizeof(info)
                ):
                    continue
                name_buf = ctypes.create_unicode_buffer(1024)
                GetModuleFileNameExW(self.process_handle, hmod, name_buf, 1024)
                base = int(info.lpBaseOfDll or 0)
                found[base] = _ModuleRecord(
                    name=Path(name_buf.value).name if name_buf.value else "",
                    path=name_buf.value,
                    base=base,
                    size=int(info.SizeOfImage),
                )
            if found:
                # Merge, never replace: at the initial loader breakpoint
                # the main module is not yet in the loader list, and
                # event-derived records (CREATE_PROCESS/LOAD_DLL) must
                # survive a refresh that simply does not list them yet.
                self.modules.update(found)
        return self.modules

    def thread_ids(self) -> list[int]:
        return sorted(self.threads)

    def switch_thread(self, tid: int) -> dict[str, Any]:
        self._require_session()
        if tid not in self.threads:
            raise DebuggerError(f"Thread {tid} not found")
        self.current_tid = tid
        return {"current_tid": tid}

    def stack_frames(self, max_frames: int = 25) -> dict[str, Any]:
        self._require_session()
        if self.current_tid is None:
            raise DebuggerError("No current thread (process not stopped?)")
        regs = self.registers(self.current_tid)
        ip_key = "eip" if self.target32 else "rip"
        frames: list[dict[str, Any]] = []
        heuristic = False

        def frame_entry(index: int, addr: int) -> dict[str, Any]:
            entry = {"frame": index}
            entry.update(self._annotate(addr))
            return entry

        frames.append(frame_entry(0, regs[ip_key]))
        # Stopped on the first instruction (push ebp) or right after it:
        # the frame is not set up yet, so the EBP chain starts at the
        # caller's frame and the immediate caller would be missing.
        sp = regs["esp" if self.target32 else "rsp"]
        caller_slot = None
        try:
            head = self.read_memory_bytes(regs[ip_key], 4)
        except DebuggerError:
            head = b""
        if head[:1] == b"\x55":
            caller_slot = sp
        elif head[:2] in (b"\x8b\xec", b"\x89\xe5") or head[:3] in (
            b"\x48\x8b\xec", b"\x48\x89\xe5"
        ):
            caller_slot = sp + self.ptr_size
        if caller_slot is not None:
            try:
                ret = self.read_int(caller_slot, self.ptr_size)
                if ret:
                    frames.append(frame_entry(len(frames), ret))
            except DebuggerError:
                pass
        # Win64 used the 32-bit 'ebp' alias, truncating the frame pointer.
        ebp = regs["ebp" if self.target32 else "rbp"]
        seen: set[int] = set()
        steps = 0
        while ebp and len(frames) <= max_frames and steps < max_frames:
            steps += 1
            if ebp in seen:
                break
            seen.add(ebp)
            try:
                saved = self.read_int(ebp, self.ptr_size)
                ret = self.read_int(ebp + self.ptr_size, self.ptr_size)
            except DebuggerError:
                break
            if ret == 0:
                break
            frames.append(frame_entry(len(frames), ret))
            if saved == 0 or saved == ebp:
                break
            ebp = saved
        if len(frames) < 2 and not self.target32:  # chain gave nothing
            # x64 without frame pointers: heuristic stack scan for return
            # addresses pointing into the main module. Marked honestly.
            heuristic = True
            rsp = regs["rsp"]
            main = self._find_main_module()
            try:
                raw = self.read_memory_bytes(rsp, 4096)
            except DebuggerError:
                raw = b""
            for off in range(0, len(raw) - 7, 8):
                val = int.from_bytes(raw[off:off + 8], "little")
                if main is not None and main.base <= val < main.base + main.size:
                    frames.append(frame_entry(len(frames), val))
                    if len(frames) > max_frames:
                        break
        return {"frames": frames, "heuristic": heuristic}

    # -- status ------------------------------------------------------------------------------
    def status(self, extra_stop: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._session_alive:
            return {"state": "no_session"}
        main = self._find_main_module()
        state = "exited" if self.exited else ("stopped" if self.pending else "running")
        result: dict[str, Any] = {
            "state": state,
            "pid": self.pid,
            "arch": "Win32" if self.target32 else "Win64",
            "exe": str(self.exe_path) if self.exe_path else None,
            "main_module_base": hex(main.base) if main else None,
            "map": str(self.map_path) if self.map_path else None,
            "tds": str(self.tds_path) if self.tds_path else None,
            "current_tid": self.current_tid,
            "threads": sorted(self.threads),
            "module_count": len(self.modules),
            "breakpoints": self.list_breakpoints(),
            "last_stop": extra_stop or self.last_stop,
            "exit_code": self.exit_code,
            "events_tail": list(self.events)[-10:],
        }
        return result

    # -- event loop ----------------------------------------------------------------------------
    def _try_continue(self, pid: int, tid: int, disposition: int) -> bool:
        """ContinueDebugEvent with retries.

        The initial WOW64 loader breakpoint is delivered in two
        stages (native, then WX86); the first ContinueDebugEvent for
        the native stage intermittently fails with
        ERROR_INVALID_HANDLE, while a retry after a short pause
        succeeds. Without the retry the target thread stays frozen
        at the loader breakpoint and no further debug events are
        ever delivered (the failure is silent unless checked).
        """
        for attempt in range(25):
            if ContinueDebugEvent(pid, tid, disposition):
                return True
            if attempt < 24:
                time.sleep(0.005)
        return False

    def _continue_pending(self, default_disposition: int | None = None) -> None:
        if self.pending is None:
            return
        disp = default_disposition if default_disposition is not None else self.pending.disposition
        if self._try_continue(self.pending.pid, self.pending.tid, disp):
            self.pending = None
            self._pending_fail_logged = False
            return
        # The kernel still rejects the continue: keep the pending
        # event (the wait loop retries it on every poll) rather than
        # losing it and leaving the thread frozen at the breakpoint.
        if not self._pending_fail_logged:
            self._pending_fail_logged = True
            self._log_event(
                "continue",
                f"ContinueDebugEvent rejected for pid={self.pending.pid} "
                f"tid={self.pending.tid}; retrying while waiting",
            )

    def _wait_event(self, timeout_ms: int) -> DEBUG_EVENT | None:
        evt = DEBUG_EVENT()
        if WaitForDebugEvent(ctypes.byref(evt), timeout_ms):
            return evt
        return None

    def _handle_non_exception_event(self, evt: DEBUG_EVENT) -> None:
        """Process bookkeeping events; always continues the event."""
        code = int(evt.dwDebugEventCode)
        tid = int(evt.dwThreadId)
        if code == CREATE_PROCESS_DEBUG_EVENT:
            info = evt.u.CreateProcessInfo
            _close(int(info.hFile or 0))
            _close(int(info.hProcess or 0))
            _close(int(info.hThread or 0))
            base = int(info.lpBaseOfImage or 0)
            self.threads.add(tid)
            if self.exe_path is not None:
                self.modules[base] = _ModuleRecord(
                    name=self.exe_path.name, path=str(self.exe_path),
                    base=base, size=self.image_size,
                )
        elif code == CREATE_THREAD_DEBUG_EVENT:
            info = evt.u.CreateThread
            _close(int(info.hThread or 0))
            self.threads.add(tid)
            self._apply_hw_to_thread(tid)
        elif code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = int(info.lpBaseOfImage or 0)
            path = ""
            name_buf = ctypes.create_unicode_buffer(1024)
            if info.hFile and GetFinalPathNameByHandleW(
                info.hFile, name_buf, 1024, 0
            ):
                path = name_buf.value
                if path.startswith("\\\\?\\"):
                    path = path[4:]
            _close(int(info.hFile or 0))
            self.modules[base] = _ModuleRecord(
                name=Path(path).name if path else "",
                path=path, base=base, size=0,
            )
        elif code == UNLOAD_DLL_DEBUG_EVENT:
            self.modules.pop(int(evt.u.UnloadDll.lpBaseOfImage or 0), None)
        elif code == EXIT_THREAD_DEBUG_EVENT:
            self.threads.discard(tid)
        elif code == OUTPUT_DEBUG_STRING_EVENT:
            info = evt.u.DebugString
            try:
                if info.fUnicode:
                    raw = self._read_memory_bytes_no_session_check(
                        int(info.lpDebugStringData or 0),
                        int(info.nDebugStringLength) * 2,
                    )
                    text = raw.decode("utf-16-le", errors="ignore")
                else:
                    raw = self._read_memory_bytes_no_session_check(
                        int(info.lpDebugStringData or 0),
                        int(info.nDebugStringLength),
                    )
                    text = raw.decode("utf-8", errors="ignore")
                if text.strip():
                    self._log_event("output", text.strip())
            except DebuggerError:
                pass
        if not self._try_continue(int(evt.dwProcessId), tid, DBG_CONTINUE):
            self._log_event(
                "continue",
                f"ContinueDebugEvent rejected for tid={tid} (code={code}); "
                "retrying while waiting",
            )
            self.pending = _PendingEvent(int(evt.dwProcessId), tid, code, DBG_CONTINUE)

    def _read_memory_bytes_no_session_check(self, addr: int, size: int) -> bytes:
        # Output-string events can arrive before session fields are set in
        # exotic orderings; read via the raw handle directly.
        if self.process_handle is None:
            raise DebuggerError("no process handle")
        buf = ctypes.create_string_buffer(max(size, 1))
        read = ctypes.c_size_t(0)
        ok = ReadProcessMemory(
            self.process_handle, ctypes.c_void_p(addr), buf, size,
            ctypes.byref(read),
        )
        if not ok:
            raise DebuggerError(_win_error())
        return buf.raw[: read.value]

    def _drain_events(self, idle_s: float = 0.3, max_s: float = 5.0) -> None:
        started = time.monotonic()
        idle_since = time.monotonic()
        while time.monotonic() - started < max_s:
            evt = self._wait_event(50)
            if evt is None:
                if time.monotonic() - idle_since >= idle_s:
                    return
                continue
            idle_since = time.monotonic()
            if int(evt.dwDebugEventCode) == EXCEPTION_DEBUG_EVENT:
                # Attach-time artifacts (initial breakpoints of the loader
                # sequence): continue them; no user breakpoints exist yet.
                self._try_continue(
                    int(evt.dwProcessId), int(evt.dwThreadId), DBG_CONTINUE
                )
            elif int(evt.dwDebugEventCode) == EXIT_PROCESS_DEBUG_EVENT:
                self._try_continue(
                    int(evt.dwProcessId), int(evt.dwThreadId), DBG_CONTINUE
                )
                self.exited = True
                self.exit_code = int(evt.u.ExitProcess.dwExitCode)
                return
            else:
                self._handle_non_exception_event(evt)

    def _make_stop(
        self, reason: str, tid: int, ip: int | None = None,
        bp: Breakpoint | None = None, exc_code: int | None = None,
        notes: list[str] | None = None,
    ) -> dict[str, Any]:
        stop: dict[str, Any] = {"reason": reason, "tid": tid}
        if ip is not None:
            stop.update(self._annotate(ip))
        if bp is not None:
            stop["breakpoint_id"] = bp.id
            stop["breakpoint_kind"] = bp.kind
            stop["label"] = bp.label
            stop["hit_count"] = bp.hit_count
        if exc_code is not None:
            stop["exception_code"] = hex(exc_code)
        if notes:
            stop["notes"] = notes
        self.last_stop = stop
        if reason != "initial_breakpoint":
            # Any substantive stop ends the loader-startup phase.
            self._startup_phase = False
        return stop

    def _hw_exec_bp_at(self, addr: int) -> Breakpoint | None:
        for bp in self.breakpoints.values():
            if bp.kind == "hw_exec" and bp.enabled and bp.address == addr:
                return bp
        return None

    def _prepare_step_from_stop(self, mode: str) -> bool:
        """Set up TF/temp breakpoints for a step issued from a stopped state.

        Returns True when the step was armed (caller continues the pending
        event and enters the loop).
        """
        if self.current_tid is None or self.pending is None:
            return False
        tid = self.current_tid
        if mode == "step_into":
            if tid in self._bp_step:
                self._bp_step[tid]["report_on_ss"] = True
            elif self.last_stop and self.last_stop.get("reason") == "hardware_breakpoint":
                self._arm_hw_step_over(tid, report_on_ss=True)
            else:
                ctx, handle = self._get_context(tid, suspend=False)
                try:
                    self._ctx_set_eflags_tf(ctx, True)
                    self._set_context(handle, ctx)
                finally:
                    self._release_context_thread(handle)
                self._plain_step_tid = tid
            return True
        if mode in ("step_over", "step_out"):
            ctx, handle = self._get_context(tid, suspend=False)
            try:
                ip = self._ctx_ip(ctx)
                sp = self._ctx_sp(ctx)
                bp_frame = self._ctx_bp(ctx)
            finally:
                self._release_context_thread(handle)
            target: int | None = None
            if mode == "step_over":
                decoded = self._disasm_one(ip)
                if decoded is not None and decoded[0] == "call":
                    target = ip + decoded[1]
            else:  # step_out
                try:
                    if bp_frame:
                        target = self.read_int(bp_frame + self.ptr_size, self.ptr_size)
                    if not target:
                        target = self.read_int(sp, self.ptr_size)
                except DebuggerError:
                    target = None
            if target:
                main = self._find_main_module()
                code_ok = False
                if main is not None and main.base + 0x1000 <= target < main.base + main.size:
                    code_ok = True
                # Temp breakpoint outside the main module (e.g. into a DLL
                # return path) is still useful; require only readability.
                if target not in self._soft_by_addr:
                    try:
                        self._insert_temp_soft_breakpoint(
                            target, f"temp:{mode} target 0x{target:X}"
                        )
                        code_ok = True
                    except DebuggerError:
                        code_ok = False
                if code_ok:
                    # If we are stopped on a soft BP we are already armed
                    # with TF for pass-over; the temp BP stops the step.
                    return True
            # Fallback: plain single-step (still useful, honestly labelled
            # by the caller via the stop reason).
            return self._prepare_step_from_stop("step_into")
        return False

    def _arm_hw_step_over(self, tid: int, report_on_ss: bool) -> None:
        """Temporarily disable the exec HW BP on this thread + set TF."""
        if self.last_stop is None:
            return
        bp_id = self.last_stop.get("breakpoint_id")
        bp = self.breakpoints.get(bp_id) if bp_id is not None else None
        if bp is None or bp.slot is None:
            return
        ctx, handle = self._get_context(tid, suspend=False)
        try:
            dr7 = int(ctx.Dr7) & ~(1 << (bp.slot * 2))
            ctx.Dr7 = dr7
            self._ctx_set_eflags_tf(ctx, True)
            self._set_context(handle, ctx)
        finally:
            self._release_context_thread(handle)
        self._bp_step[tid] = {
            "bp_id": None, "hw_slot": bp.slot, "report_on_ss": report_on_ss,
        }

    def continue_run(
        self, mode: str = "continue", timeout_s: float | None = None,
        break_in: bool = True,
    ) -> dict[str, Any]:
        """Resume the target. On timeout, break_in=True breaks into it
        (DebugBreakProcess); break_in=False returns reason 'running' and
        leaves it running (the next continue keeps waiting for events)."""
        if threading.get_ident() != self._engine_tid:
            return self._run_on_engine_thread(
                self.continue_run, mode, timeout_s, break_in
            )
        with self._lock:
            self._require_session()
            if self.exited:
                return self.status()
            if mode != "continue":
                self._require_stopped()
            return self._run_until_stop(mode, timeout_s, break_in)

    def _require_stopped(self) -> None:
        # After a 'running' timeout no event is held: stepping would
        # continue nothing and wait on a running target.
        if self.pending is None and not self.exited:
            raise DebuggerError(
                "Target is running; call debug_continue (optionally "
                "break_in=true) or debug_interrupt first"
            )

    def _run_until_stop(
        self, mode: str, timeout_s: float | None = None, break_in: bool = True
    ) -> dict[str, Any]:
        # _run_active lets detach/terminate notice a blocked run loop
        # (which holds the engine lock) and break into the target first.
        self._run_active = True
        try:
            return self._run_until_stop_inner(mode, timeout_s, break_in)
        finally:
            self._run_active = False

    def _run_until_stop_inner(
        self, mode: str, timeout_s: float | None = None, break_in: bool = True
    ) -> dict[str, Any]:
        # --- resume phase ---------------------------------------------------
        if self.pending is not None:
            # A consumed temp breakpoint (step_over/step_out target) leaves
            # report_on_ss set for its pass-over; only an explicit step_into
            # may report that single-step, otherwise a plain continue stops
            # one instruction later with a bogus step_into.
            if mode != "step_into" and self.current_tid in self._bp_step:
                self._bp_step[self.current_tid]["report_on_ss"] = False
            if mode == "continue":
                if (
                    self.last_stop is not None
                    and self.last_stop.get("reason") == "hardware_breakpoint"
                    and self.current_tid is not None
                ):
                    bp_id = self.last_stop.get("breakpoint_id")
                    bp = self.breakpoints.get(bp_id) if bp_id is not None else None
                    if bp is not None and bp.kind == "hw_exec":
                        self._arm_hw_step_over(self.current_tid, report_on_ss=False)
                self._interrupt_requested = False
                self._continue_pending()
            elif mode in ("step_into", "step_over", "step_out"):
                if self._prepare_step_from_stop(mode):
                    self._continue_pending()
                else:
                    self._continue_pending()
            else:  # load mode: pending exists only for the initial stop
                self._continue_pending()
        deadline = time.monotonic() + timeout_s if timeout_s else None
        broke_for_timeout = False
        hard_deadline: float | None = None
        started_at = time.monotonic()
        last_event_at = started_at

        # --- event loop -------------------------------------------------------
        while True:
            if not self._session_alive:
                return {"reason": "detached"}
            now = time.monotonic()
            # Watchdog 1: caller deadline expired -> break into the
            # target, then allow a grace window for the resulting stop.
            # If no stop arrives (target wedged, break-in ineffective),
            # return instead of waiting forever. No event is in hand at
            # this point (every processed event was continued), so the
            # session stays consistent and pending remains None.
            if (
                deadline is not None and not break_in and mode == "continue"
                and self.pending is None and now >= deadline
            ):
                # No break-in: DebugBreakProcess into a busy target is
                # intrusive (and kills 32-bit targets under Wine). Nothing
                # is held, so the session stays consistent.
                return {
                    "reason": "running",
                    "waited_seconds": round(now - started_at, 1),
                    "hint": "still running; call debug_continue again to keep "
                            "waiting, or debug_continue(break_in=true) / "
                            "debug_interrupt to break in",
                }
            if deadline is not None and not broke_for_timeout and now >= deadline:
                broke_for_timeout = True
                self._interrupt_requested = True
                if self.process_handle is not None:
                    DebugBreakProcess(self.process_handle)
                hard_deadline = now + 5.0
            if hard_deadline is not None and now >= hard_deadline:
                stop = {
                    "reason": "watchdog_timeout",
                    "tid": self.current_tid,
                    "waited_seconds": round(now - started_at, 1),
                    "hint": "target did not stop after break-in; "
                            "try debug_interrupt, debug_detach or debug_terminate",
                }
                self._log_event(
                    "watchdog",
                    f"no stop within grace after break-in "
                    f"(waited {now - started_at:.1f}s)",
                )
                self._startup_phase = False
                self.last_stop = stop
                return stop
            # Watchdog 2: startup phase with no events at all for 10s
            # means the loader is wedged; break in once. Launch/attach
            # internal runs only ("load" mode): a user continue on a
            # running application legitimately produces no debug
            # events for long stretches and must not be interrupted.
            if (
                mode == "load" and self._startup_phase
                and not broke_for_timeout
                and hard_deadline is None and now - last_event_at > 10.0
            ):
                broke_for_timeout = True
                self._interrupt_requested = True
                if self.process_handle is not None:
                    DebugBreakProcess(self.process_handle)
                hard_deadline = now + 5.0
                self._log_event(
                    "watchdog", "startup phase idle for 10s; breaking in"
                )
            evt = self._wait_event(100)
            if evt is None:
                if self.pending is not None:
                    # A previous continue was rejected by the kernel
                    # (see _try_continue); retry it so the frozen
                    # thread can produce the next debug event.
                    self._continue_pending()
                continue
            last_event_at = time.monotonic()
            code = int(evt.dwDebugEventCode)
            tid = int(evt.dwThreadId)
            pid = int(evt.dwProcessId)

            if code != EXCEPTION_DEBUG_EVENT:
                if code == EXIT_PROCESS_DEBUG_EVENT:
                    self.exited = True
                    self.exit_code = int(evt.u.ExitProcess.dwExitCode)
                    self.current_tid = None
                    ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                    self._log_event(
                        "exit", f"Process exited with code {self.exit_code}"
                    )
                    stop = self._make_stop("exited", tid, exc_code=None)
                    stop["exit_code"] = self.exit_code
                    return stop
                self._handle_non_exception_event(evt)
                continue

            # ---- exception events -------------------------------------------
            self.current_tid = tid
            self.threads.add(tid)
            exc = evt.u.Exception
            exc_code = int(exc.ExceptionRecord.ExceptionCode)
            exc_addr = int(exc.ExceptionRecord.ExceptionAddress or 0)

            if exc_code in (STATUS_BREAKPOINT, STATUS_WX86_BREAKPOINT):
                try:
                    ctx, handle = self._get_context(tid, suspend=False)
                except DebuggerError as exc:
                    self._log_event(
                        "exception",
                        f"context fetch timed out at BP 0x{exc_addr:X}: {exc}; "
                        "continuing event",
                    )
                    if not self._try_continue(pid, tid, DBG_CONTINUE):
                        self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    continue
                try:
                    ip = self._ctx_ip(ctx)
                    hit_addr = ip - 1
                    soft_id = self._soft_by_addr.get(exc_addr)
                    if soft_id is None:
                        soft_id = self._soft_by_addr.get(hit_addr)
                    bp = self.breakpoints.get(soft_id) if soft_id is not None else None
                    if bp is None:
                        # Diagnostic for unknown breakpoints (rare path;
                        # the hot soft-hit path stays quiet).
                        self._log_event(
                            "exception",
                            f"BP exc=0x{exc_code:08X} exc_addr=0x{exc_addr:X} "
                            f"ip=0x{ip:X} dr6=0x{int(ctx.Dr6):X} dr7=0x{int(ctx.Dr7):X} "
                            f"soft_id={soft_id} tf={bool(int(ctx.EFlags) & EFLAGS_TF)}",
                        )
                    if bp is not None and bp.enabled:
                        bp.hit_count += 1
                        # Restore original byte and rewind IP onto the
                        # breakpoint, then arm TF to pass over it.
                        if bp.original_byte is not None:
                            self._write_byte_raw(bp.address, bp.original_byte)
                        self._ctx_set_ip(ctx, bp.address)
                        self._ctx_set_eflags_tf(ctx, True)
                        try:
                            self._set_context(handle, ctx)
                        except DebuggerError as exc:
                            self._log_event(
                                "exception",
                                f"context set timed out at BP pass-over: {exc}; "
                                "continuing event",
                            )
                            if not self._try_continue(pid, tid, DBG_CONTINUE):
                                self.pending = _PendingEvent(
                                    pid, tid, code, DBG_CONTINUE
                                )
                            if bp.label == "__entry__":
                                # Consume the launch entry stop here:
                                # the pass-over below would be skipped.
                                self._remove_soft_bytes(bp)
                                self.breakpoints.pop(bp.id, None)
                                self._entry_bp_planted = False
                                return self._make_stop(
                                    "initial_breakpoint", tid, bp.address, bp
                                )
                            continue
                    else:
                        bp = None
                finally:
                    self._release_context_thread(handle)

                if bp is not None:
                    passes, note = self._condition_passes(bp, tid)
                    notes = [note] if note else []
                    if passes:
                        notes.extend(self._run_actions(bp, tid))
                    if not bp.internal:
                        self._bp_step[tid] = {
                            "bp_id": bp.id, "hw_slot": None, "report_on_ss": False,
                        }
                    else:
                        # Temporary step breakpoint: consume it now (byte
                        # already restored above), pass over via TF only.
                        self._remove_soft_bytes(bp)
                        self.breakpoints.pop(bp.id, None)
                        self._bp_step[tid] = {
                            "bp_id": None, "hw_slot": None, "report_on_ss": True,
                        }
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    self._log_event(
                        "breakpoint",
                        f"bp#{bp.id} hit at 0x{bp.address:X} ({note})",
                    )
                    if bp.label == "__entry__":
                        # Launch entry stop: consume the temporary
                        # breakpoint and report the initial stop.
                        self._remove_soft_bytes(bp)
                        self.breakpoints.pop(bp.id, None)
                        self._entry_bp_planted = False
                        return self._make_stop(
                            "initial_breakpoint", tid, bp.address, bp, notes=notes
                        )
                    if passes and bp.stop:
                        reason = (
                            "step_completed" if bp.internal else "breakpoint"
                        )
                        return self._make_stop(reason, tid, bp.address, bp, notes=notes)
                    # Condition false (or log-only): pass over and keep running.
                    self._continue_pending()
                    continue
                # Stale INT3 event for a just-deleted soft breakpoint:
                # the thread froze past the INT3 before the deletion,
                # the kernel queued the event, and it surfaces only now
                # (byte already restored by the deletion). Pass over the
                # original instruction silently instead of stopping.
                deleted_at = self._deleted_soft.get(exc_addr)
                if deleted_at is None:
                    deleted_at = self._deleted_soft.get(hit_addr)
                if deleted_at is not None and time.monotonic() - deleted_at <= 60:
                    ctx, handle = self._get_context(tid, suspend=False)
                    try:
                        self._ctx_set_ip(ctx, hit_addr)
                        self._ctx_set_eflags_tf(ctx, True)
                        self._set_context(handle, ctx)
                    finally:
                        self._release_context_thread(handle)
                    self._bp_step[tid] = {
                        "bp_id": None, "hw_slot": None, "report_on_ss": False,
                    }
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    self._log_event(
                        "breakpoint",
                        f"swallowed stale BP event at 0x{exc_addr:X} "
                        "(recently deleted soft breakpoint)",
                    )
                    self._continue_pending()
                    continue
                # INT3 arriving where only a hardware-exec breakpoint
                # exists now: synthesize the hardware hit.
                hw_bp = self._hw_exec_bp_at(exc_addr) or self._hw_exec_bp_at(hit_addr)
                if hw_bp is not None and hw_bp.enabled:
                    ctx, handle = self._get_context(tid, suspend=False)
                    try:
                        self._ctx_set_ip(ctx, hit_addr)
                        self._ctx_set_eflags_tf(ctx, True)
                        self._set_context(handle, ctx)
                    finally:
                        self._release_context_thread(handle)
                    hw_bp.hit_count += 1
                    passes, note = self._condition_passes(hw_bp, tid)
                    notes = [note] if note else []
                    if passes:
                        notes.extend(self._run_actions(hw_bp, tid))
                    if hw_bp.slot is not None:
                        self._set_hw_slot_for_thread(tid, hw_bp.slot, False)
                    self._bp_step[tid] = {
                        "bp_id": None, "hw_slot": hw_bp.slot, "report_on_ss": False,
                    }
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    self._log_event(
                        "hw_breakpoint",
                        f"hw bp#{hw_bp.id} (hw_exec) INT3-synthesized hit "
                        f"at 0x{hw_bp.address:X} ({note})",
                    )
                    if passes and hw_bp.stop:
                        return self._make_stop(
                            "hardware_breakpoint", tid, hit_addr, hw_bp, notes=notes
                        )
                    self._continue_pending()
                    continue
                if mode == "load":
                    # Loader-stage breakpoint: never hold it across
                    # tool calls - continuing it later intermittently
                    # fails permanently with ERROR_INVALID_HANDLE and
                    # wedges the thread. Plant a temporary breakpoint
                    # at the entry point on the first loader stage,
                    # pass every loader stage immediately, and stop at
                    # the entry breakpoint (a normal breakpoint event
                    # that can safely be held).
                    if not self._entry_bp_planted:
                        if not self._plant_entry_breakpoint():
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                            return self._make_stop("initial_breakpoint", tid, exc_addr)
                    if not self._try_continue(pid, tid, DBG_CONTINUE):
                        self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    continue
                # Unknown breakpoint (no user BP at this address).
                if self._expect_attach_break:
                    self._expect_attach_break = False
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    return self._make_stop("attached", tid, exc_addr)
                if self._interrupt_requested or broke_for_timeout:
                    self._interrupt_requested = False
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    return self._make_stop("interrupted", tid, exc_addr)
                if self._startup_phase:
                    # Loader breakpoints (ntdll64 first, then the WOW64
                    # transition into ntdll32) are internal to process
                    # startup: pass them silently like every debugger
                    # does, unless the address is in the main module.
                    main = self._find_main_module()
                    in_main = (
                        main is not None
                        and main.base <= exc_addr < main.base + max(main.size, 1)
                    )
                    if not in_main:
                        self._log_event(
                            "loader",
                            f"auto-continued loader breakpoint at 0x{exc_addr:X}",
                        )
                        if not self._try_continue(pid, tid, DBG_CONTINUE):
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                        continue
                self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                return self._make_stop("unknown_breakpoint", tid, exc_addr)

            if exc_code in (STATUS_SINGLE_STEP, STATUS_WX86_SINGLE_STEP):
                if tid in self._bp_step:
                    # Our own TF pass-over step: handled without the
                    # Dr6 fetch below (a TF step never sets hardware
                    # status bits). Wow64 context calls on
                    # stub-frozen threads can block, so keep this hot
                    # path to a single fetch and degrade on timeout.
                    info = self._bp_step.pop(tid)
                    try:
                        ctx, handle = self._get_context(tid, suspend=False)
                    except DebuggerError as exc:
                        self._log_event(
                            "exception",
                            f"context fetch timed out at SS pass-over: {exc}; "
                            "continuing event",
                        )
                        if not self._try_continue(pid, tid, DBG_CONTINUE):
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                        continue
                    try:
                        self._ctx_set_eflags_tf(ctx, False)
                        self._set_context(handle, ctx)
                    except DebuggerError as exc:
                        self._log_event(
                            "exception",
                            f"context set timed out at SS pass-over: {exc}; "
                            "continuing event",
                        )
                        self._release_context_thread(handle)
                        if not self._try_continue(pid, tid, DBG_CONTINUE):
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                        continue
                    self._release_context_thread(handle)
                    bp_id = info.get("bp_id")
                    if bp_id is not None:
                        bp = self.breakpoints.get(bp_id)
                        if bp is not None and bp.enabled and bp.kind == "soft":
                            self._write_byte_raw(bp.address, 0xCC)
                    slot = info.get("hw_slot")
                    if slot is not None:
                        self._set_hw_slot_for_thread(tid, int(slot), True)
                    if info.get("report_on_ss"):
                        self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                        ip = self._ctx_ip(ctx)
                        return self._make_stop("step_into", tid, ip)
                    if not self._try_continue(pid, tid, DBG_CONTINUE):
                        self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    continue

                # Not our pass-over step: fetch the context to inspect
                # Dr6 for a hardware breakpoint hit.
                try:
                    ctx, handle = self._get_context(tid, suspend=False)
                except DebuggerError as exc:
                    self._log_event(
                        "exception",
                        f"context fetch timed out at SS: {exc}; continuing event",
                    )
                    if not self._try_continue(pid, tid, DBG_CONTINUE):
                        self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    continue
                try:
                    dr6 = int(ctx.Dr6)
                    hw_bits = dr6 & 0xF
                finally:
                    self._release_context_thread(handle)

                if hw_bits:
                    slot = next(s for s in range(4) if hw_bits & (1 << s))
                    bp_id = self._hw_by_slot.get(slot)
                    bp = self.breakpoints.get(bp_id) if bp_id is not None else None
                    # Clear the Dr6 status bit for this slot.
                    try:
                        ctx, handle = self._get_context(tid, suspend=False)
                        try:
                            ctx.Dr6 = int(ctx.Dr6) & ~(1 << slot)
                            self._set_context(handle, ctx)
                            ip = self._ctx_ip(ctx)
                        finally:
                            self._release_context_thread(handle)
                    except DebuggerError as exc:
                        self._log_event(
                            "exception",
                            f"context timeout at HW hit: {exc}; continuing event",
                        )
                        if not self._try_continue(pid, tid, DBG_CONTINUE):
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                        continue
                    if bp is not None and bp.enabled:
                        bp.hit_count += 1
                        passes, note = self._condition_passes(bp, tid)
                        notes = [note] if note else []
                        if passes:
                            notes.extend(self._run_actions(bp, tid))
                        self._log_event(
                            "hw_breakpoint",
                            f"hw bp#{bp.id} ({bp.kind}) hit at 0x{bp.address:X} ({note})",
                        )
                        if passes and bp.stop:
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                            return self._make_stop(
                                "hardware_breakpoint", tid, ip, bp, notes=notes
                            )
                        if bp.kind == "hw_exec":
                            # Pass over the instruction with the DR slot
                            # temporarily disabled, then continue.
                            self._arm_hw_step_over(tid, report_on_ss=False)
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    self._continue_pending()
                    continue

                if self._plain_step_tid == tid:
                    self._plain_step_tid = None
                    try:
                        ctx, handle = self._get_context(tid, suspend=False)
                        try:
                            self._ctx_set_eflags_tf(ctx, False)
                            self._set_context(handle, ctx)
                            ip = self._ctx_ip(ctx)
                        finally:
                            self._release_context_thread(handle)
                    except DebuggerError as exc:
                        self._log_event(
                            "exception",
                            f"context timeout at plain step: {exc}; "
                            "continuing event",
                        )
                        if not self._try_continue(pid, tid, DBG_CONTINUE):
                            self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                        continue
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                    return self._make_stop("step_into", tid, ip)

                # Unexpected single-step: just continue.
                if not self._try_continue(pid, tid, DBG_CONTINUE):
                    self.pending = _PendingEvent(pid, tid, code, DBG_CONTINUE)
                continue

            # Other exceptions: first chance goes to the app's SEH
            # handlers (Delphi uses them heavily); second chance stops.
            first_chance = int(exc.dwFirstChance) != 0
            self._log_event(
                "exception",
                f"0x{exc_code:08X} at 0x{exc_addr:X} "
                f"({'first' if first_chance else 'second'} chance) tid={tid}",
            )
            if first_chance:
                ContinueDebugEvent(pid, tid, DBG_EXCEPTION_NOT_HANDLED)
                continue
            self.pending = _PendingEvent(
                pid, tid, code, DBG_EXCEPTION_NOT_HANDLED
            )
            return self._make_stop(
                "exception", tid, exc_addr, exc_code=exc_code
            )


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

def _json(payload: Any) -> str:
    return json.dumps(payload, indent=1, default=str)


# Upper bound for one debug_read_memory call: the dump is returned inline
# to the client, and an unbounded size could exhaust server memory.
_MAX_READ_SIZE = 64 * 1024


def _readonly() -> bool:
    return os.environ.get("DELPHI_MCP_READONLY", "").strip().lower() in (
        "1", "true", "yes", "on"
    )


def _check_writable(what: str) -> None:
    """Refuse state-changing tools when DELPHI_MCP_READONLY is set, so an
    agent can be limited to inspection (memory, registers, code exec)."""
    if _readonly():
        raise DebuggerError(
            f"{what} is disabled: DELPHI_MCP_READONLY=1 (read-only session)"
        )


_WRITE_ACTIONS = ("set_register", "write_memory")


def _default_continue_timeout() -> float:
    # Finite default so a forgotten breakpoint never blocks the client
    # forever; DELPHI_CONTINUE_TIMEOUT overrides it (seconds).
    try:
        return max(0.1, float(os.environ.get("DELPHI_CONTINUE_TIMEOUT", "30")))
    except ValueError:
        return 30.0


def _addr_arg(value: Any) -> int | None:
    """Address argument of an MCP tool: int or a string like '0x41BF00'.

    Tool results print addresses as hex strings, so clients pass them back
    verbatim; an int-only parameter rejected them in schema validation.
    """
    if value is None or isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except ValueError:
        raise DebuggerError(f"Bad address {value!r} (expected int or '0x...')")


def register_debug_tools(mcp: Any, server: Any) -> None:
    """Register debug_* tools on the FastMCP server.

    ``server`` is the DelphiMCPServer instance (duck-typed): it provides
    ``_project_dir()``, ``_delphi_bin_dirs()`` and ``_toolchain_info()``.
    """

    def engine() -> Win32Debugger:
        existing = getattr(server, "_win32_debugger", None)
        if existing is None:
            existing = Win32Debugger(project_dir_resolver=server._project_dir)
            server._win32_debugger = existing
        return existing

    @mcp.tool()
    async def debug_check_environment() -> str:
        """Report the Delphi toolchain found via DELPHI_BIN_PATH/DELPHI_PATH.

        Shows the configured bin folders and the dcc32/dcc64/rsvars/msbuild
        executables taken from them, plus where the debugger engine comes
        from. The engine is built into this server (Win32 Debug API):
        RAD Studio's bin contains no standalone command-line debugger -
        only IDE packages (dbkdebugide260.bpl etc., needing the IDE host)
        and the IDE debug kernel dbkw64_26_0.exe with undocumented IPC.
        """
        info = server._toolchain_info()
        info["debugger_engine"] = (
            "builtin Win32 Debug API engine (ctypes); no standalone "
            "CLI debugger ships in the RAD Studio bin folder"
        )
        info["capstone"] = _HAS_CAPSTONE
        return _json(info)

    @mcp.tool()
    async def debug_status() -> str:
        """Current debug session state: pid, arch, threads, breakpoints,
        last stop (reason, file/line, ip) and the debugger event tail."""
        return _json(await asyncio.to_thread(engine().status))

    @mcp.tool()
    async def debug_launch(
        exe_path: str | None = None,
        args: list[str] | None = None,
        workdir: str | None = None,
    ) -> str:
        """Launch an executable under the debugger (stops at the
        executable entry point, before user code). exe_path defaults to the exe
        matching the project in the project directory
        (DELPHI_PROJECT_DIR / workdir), newest .exe as fallback."""
        try:
            result = await asyncio.to_thread(
                engine().launch, exe_path, args, workdir
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_attach(pid: int) -> str:
        """Attach to a running process and stop it (DebugActiveProcess)."""
        try:
            result = await asyncio.to_thread(engine().attach, pid)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_detach() -> str:
        """Detach: restore breakpoint bytes, clear hardware breakpoints,
        stop debugging. The target keeps running."""
        return _json(await asyncio.to_thread(engine().detach))

    @mcp.tool()
    async def debug_terminate() -> str:
        """Terminate the debuggee process."""
        return _json(await asyncio.to_thread(engine().terminate))

    @mcp.tool()
    async def debug_continue(
        timeout_seconds: float | None = None, break_in: bool = False
    ) -> str:
        """Run the target until the next stop (breakpoint, exception,
        exit) or timeout (default 30 s, env DELPHI_CONTINUE_TIMEOUT).
        On timeout returns reason 'running' and leaves the target running;
        break_in=true breaks into it instead."""
        timeout = (
            float(timeout_seconds) if timeout_seconds is not None
            else _default_continue_timeout()
        )
        try:
            result = await asyncio.to_thread(
                engine().continue_run, "continue", timeout, bool(break_in)
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_interrupt() -> str:
        """Break into the running target (DebugBreakProcess). Use while a
        debug_continue call is blocked in another request."""
        try:
            return _json(await asyncio.to_thread(engine().interrupt))
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_step_line(into: bool = False) -> str:
        """Step until the source line changes, using map line info.
        Default is IDE F8 (steps over all calls); into=true is F7-like
        (enters procedures with line info). Stops early on
        breakpoints/exceptions. debug_step_into is the single-instruction
        step."""
        try:
            result = await asyncio.to_thread(
                engine().step_line, 20000, 60.0, bool(into)
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_step_into() -> str:
        """Execute one instruction (TF single-step) and stop."""
        try:
            result = await asyncio.to_thread(engine().continue_run, "step_into", 30.0)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_step_over() -> str:
        """Execute one statement: if the current instruction is a CALL,
        run until after it returns; otherwise single-step."""
        try:
            result = await asyncio.to_thread(engine().continue_run, "step_over", 60.0)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_step_out() -> str:
        """Run until the current routine returns to its caller."""
        try:
            result = await asyncio.to_thread(engine().continue_run, "step_out", 60.0)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_set_breakpoint(
        address: int | str | None = None,
        symbol: str | None = None,
        file: str | None = None,
        line: int | None = None,
        kind: str = "soft",
        size: int | None = None,
        condition: str | None = None,
        stop: bool = True,
        actions: list | None = None,
    ) -> str:
        """Set a breakpoint by address, map symbol, or source file+line.

        kind: soft (INT3) | hw_exec | hw_write | hw_read (DR0-DR3, size
        bytes 1/2/4/8 for data watches). condition: debugger expression
        evaluated on every hit - the process only stops when it is true.
        actions: on-hit operations, e.g. [{"log": "total"}, {"set_register":
        {"eax": "0"}}, {"write_memory": {"address": "0x..", "data_hex":
        "DEADBEEF"}}]. stop=false keeps the process running and only logs
        hits (read them back via debug_status events_tail).
        """
        try:
            if actions and any(
                k in dict(a) for a in actions for k in _WRITE_ACTIONS
            ):
                _check_writable("breakpoint write actions")
            result = await asyncio.to_thread(
                engine().set_breakpoint,
                _addr_arg(address), symbol, file, line, kind, size, condition, stop,
                [dict(a) for a in actions] if actions else None,
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_breakpoint_list() -> str:
        """List all breakpoints with kinds, conditions and hit counts."""
        return _json({"breakpoints": engine().list_breakpoints()})

    @mcp.tool()
    async def debug_breakpoint_delete(breakpoint_id: int) -> str:
        """Delete a breakpoint by id."""
        try:
            return _json(
                await asyncio.to_thread(engine().delete_breakpoint, breakpoint_id)
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_breakpoint_enable(
        breakpoint_id: int, enabled: bool = True
    ) -> str:
        """Enable or disable a breakpoint without removing it."""
        try:
            return _json(
                await asyncio.to_thread(
                    engine().set_breakpoint_enabled, breakpoint_id, enabled
                )
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_resolve(
        symbol: str | None = None,
        file: str | None = None,
        line: int | None = None,
    ) -> str:
        """Resolve a map symbol or source file+line to a runtime address
        in the debugged main module, without setting a breakpoint."""
        eng = engine()
        try:
            eng._require_session()
            eng.refresh_modules()
            addr: int | None = None
            if symbol is not None:
                addr = eng.resolve_symbol(symbol)
            elif file is not None and line is not None:
                rec = eng._find_main_module()
                if rec is not None and eng.map is not None:
                    addr = eng.map.resolve_line(
                        file, line, rec.base, eng.image_base_pref
                    )
            if addr is None:
                return _json({"error": "not resolved (no map entry / no map loaded)"})
            return _json({"address": hex(addr), **eng._annotate(addr)})
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_registers(tid: int | None = None) -> str:
        """All registers (incl. DR0-DR7) of the current thread."""
        try:
            regs = await asyncio.to_thread(engine().registers, tid)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json({k: hex(v) for k, v in regs.items()})

    @mcp.tool()
    async def debug_set_register(name: str, value: int) -> str:
        """Set one register on the current stopped thread.
        Disabled when DELPHI_MCP_READONLY=1."""
        try:
            _check_writable("debug_set_register")
            return _json(
                await asyncio.to_thread(engine().set_register, name, int(value))
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_read_memory(
        address: int | str | None = None,
        symbol: str | None = None,
        offset: int = 0,
        size: int = 64,
    ) -> str:
        """Read target memory: hex+ASCII dump. Unreadable ranges in the
        middle are shown as gaps, not zeros."""
        eng = engine()

        def _read() -> dict[str, Any]:
            eng._require_session()
            addr = _addr_arg(address) if address is not None else eng.resolve_symbol(symbol or "")
            if addr is None:
                raise DebuggerError("address/symbol did not resolve")
            addr += int(offset)
            if not 0 < int(size) <= _MAX_READ_SIZE:
                raise DebuggerError(f"size must be 1..{_MAX_READ_SIZE}")
            chunks = eng.read_memory_partial(addr, int(size))
            lines: list[str] = []
            covered: dict[int, int] = {}
            for off, data in chunks:
                for i, b in enumerate(data):
                    covered[off + i] = b
            for row in range(0, int(size), 16):
                part = []
                text = []
                for col in range(16):
                    idx = row + col
                    if idx < size and idx in covered:
                        part.append(f"{covered[idx]:02X}")
                        ch = covered[idx]
                        text.append(chr(ch) if 32 <= ch < 127 else ".")
                    else:
                        part.append("??")
                        text.append("?")
                lines.append(
                    f"0x{addr + row:X}: {' '.join(part):47}  {''.join(text)}"
                )
            return {"address": hex(addr), "size": int(size), "dump": lines}

        try:
            return _json(await asyncio.to_thread(_read))
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_write_memory(
        address: int | str | None = None,
        symbol: str | None = None,
        offset: int = 0,
        data_hex: str = "",
    ) -> str:
        """Write hex bytes (e.g. 'DEADBEEF') to target memory.
        Disabled when DELPHI_MCP_READONLY=1."""
        eng = engine()

        def _write() -> dict[str, Any]:
            _check_writable("debug_write_memory")
            eng._require_session()
            addr = _addr_arg(address) if address is not None else eng.resolve_symbol(symbol or "")
            if addr is None:
                raise DebuggerError("address/symbol did not resolve")
            addr += int(offset)
            data = bytes.fromhex(data_hex)
            eng.write_memory_bytes(addr, data)
            return {"address": hex(addr), "written": len(data)}

        try:
            return _json(await asyncio.to_thread(_write))
        except (DebuggerError, ValueError) as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_eval(expression: str) -> str:
        """Evaluate a debugger expression in the stopped target:
        registers (eax, rip, dr0...), TDS variables by name (locals of
        the current procedure and globals), map symbols, byte[/word[/
        dword[/qword[/ptr[ memory reads, &symbol, arithmetic/logic."""
        eng = engine()

        def _eval() -> dict[str, Any]:
            eng._require_session()
            if eng.current_tid is None:
                raise DebuggerError("No stopped thread to evaluate in")
            value = eng._evaluate(expression, eng.current_tid)
            # Signed view helps when the value is a Delphi Integer/Boolean.
            signed = value - (1 << 64) if value >= (1 << 63) else value
            return {
                "expression": expression,
                "value": hex(value),
                "unsigned": value,
                "signed64": signed,
            }

        try:
            return _json(await asyncio.to_thread(_eval))
        except (DebuggerError, EvalError) as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_threads() -> str:
        """List target thread ids; the current (stopped) thread is marked."""
        eng = engine()
        return _json(
            {
                "current_tid": eng.current_tid,
                "threads": sorted(eng.threads),
            }
        )

    @mcp.tool()
    async def debug_switch_thread(tid: int) -> str:
        """Make tid the current thread for registers/stack/eval reads."""
        try:
            return _json(await asyncio.to_thread(engine().switch_thread, tid))
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_stack(max_frames: int = 25) -> str:
        """Call stack of the current thread: module+offset, nearest map
        symbol and file:line per frame (Win64 fallback is heuristic and
        flagged as such)."""
        try:
            return _json(
                await asyncio.to_thread(engine().stack_frames, int(max_frames))
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_variables(tid: int | None = None) -> str:
        """Locals/params of the current procedure from TDS debug info
        with live values (stack variables at ebp+offset, register
        variables from their CV-coded register)."""
        try:
            result = await asyncio.to_thread(engine().variables, tid)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_globals(pattern: str = "", limit: int = 100) -> str:
        """Global variables from TDS debug info whose name contains
        pattern: runtime address, type index and current value."""
        try:
            result = await asyncio.to_thread(
                engine().globals_list, pattern, int(limit)
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json({"globals": result})

    @mcp.tool()
    async def debug_fields(base: str = "Self") -> str:
        """Fields of a variable's object/record from TDS type info
        (default: Self of the current procedure) with live values."""
        try:
            result = await asyncio.to_thread(engine().fields, base)
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_find_procs(pattern: str, limit: int = 50) -> str:
        """Search procedure symbols (TDS + map publics) by name
        substring: names with runtime addresses in the main module."""
        try:
            result = await asyncio.to_thread(
                engine().find_procs, pattern, int(limit)
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json({"procedures": result})

    @mcp.tool()
    async def debug_call(
        address: int | str | None = None,
        symbol: str | None = None,
        args: list | None = None,
        timeout_seconds: float = 30.0,
    ) -> str:
        """Call a function in the stopped debuggee (no UI input needed):
        args are ints or {"string": "..."} (allocated UnicodeString,
        freed on return). The original context is restored afterwards
        unless a breakpoint/exception interrupts the call.
        Disabled when DELPHI_MCP_READONLY=1."""
        try:
            _check_writable("debug_call")
            result = await asyncio.to_thread(
                engine().call_function, _addr_arg(address), symbol, args or [],
                float(timeout_seconds),
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
        return _json(result)

    @mcp.tool()
    async def debug_modules() -> str:
        """Loaded modules of the target (name, path, base, size)."""
        eng = engine()

        def _mods() -> dict[str, Any]:
            eng._require_session()
            eng.refresh_modules()
            return {
                "modules": [
                    {
                        "name": r.name,
                        "path": r.path,
                        "base": hex(r.base),
                        "size": r.size,
                    }
                    for r in sorted(eng.modules.values(), key=lambda r: r.base)
                ]
            }

        try:
            return _json(await asyncio.to_thread(_mods))
        except DebuggerError as exc:
            return _json({"error": str(exc)})

    @mcp.tool()
    async def debug_disassemble(
        address: int | str | None = None,
        symbol: str | None = None,
        count: int = 10,
    ) -> str:
        """Disassemble instructions at an address/symbol (default: current
        IP) with capstone."""
        try:
            return _json(
                await asyncio.to_thread(
                    engine().disassemble, _addr_arg(address), symbol, int(count), None
                )
            )
        except DebuggerError as exc:
            return _json({"error": str(exc)})
