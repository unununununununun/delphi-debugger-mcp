# delphi-debugger — instructions for AI agents

MCP server for Delphi (RAD Studio): project compilation and a **built-in debugger**
on the Win32 Debug API. Works from any MCP client (Cursor, Claude Code, etc.) —
no IDE plugin and no running IDE required.

## When to use

- "Set a breakpoint / inspect a variable / why is it crashing" in a Delphi app
- Reproducing a scenario without clicking through the UI (`debug_call`)
- Step-by-step debugging with state inspection at every stop

## Target project requirements

- A detailed `.map` next to the exe: for `.dproj` — `DCC_MapFile=3`
  (the `compile` tool passes this itself), for `.dpr` — `dcc32 -GD -M`
- Variable names need a `.tds` next to the exe: `dcc32 -VT` or
  `DCC_DebugInfoInTds=true`. Without it, only registers/memory/addresses work
- `DELPHI_PROJECT_DIR` defaults to the project folder from the server config

## Golden rules

1. One active session per server process. Do not run two debug sessions in parallel.
2. The process is **frozen** while stopped on a breakpoint. Do not leave it that way for long:
   either `debug_continue`, or `debug_detach` (the application will keep running).
3. Inspection/stepping/calls require a stopped thread (after a breakpoint hit).
4. When finished — always `debug_detach` (or `debug_terminate` if the process is no longer needed).

## Recipes (tool sequences)

### 1. Break on a line and inspect

```
debug_launch(exe_path="...\\App.exe")            # stop at entry point
debug_set_breakpoint(file="Unit1.pas", line=42)
debug_continue(timeout_seconds=120)              # wait for hit (user clicks)
debug_status / debug_variables / debug_fields(base="Self")
debug_eval(expression="Self.SomeField")
debug_stack(max_frames=25)
debug_detach()
```

### 2. Stepping

```
debug_step_line()        # until the source line changes (like F8)
debug_step_into()        # one instruction
debug_step_over()        # whole statement (CALL is skipped through)
debug_step_out()         # leave the current subroutine
```

### 3. Conditional breakpoint with actions (without stopping the process)

```
debug_set_breakpoint(file="U.pas", line=10, condition="Total == 1000000",
                     actions=[{"log": "Total"}], stop=false)
debug_continue(...)
debug_status   # hit events appear in events_tail
```

### 4. Reproduce without UI: call a function directly

```
debug_find_procs(pattern="lbEditClick")          # procedure addresses by name
debug_call(symbol="Sum3", args=[10, 20, 12])     # result in result (RAX/EAX)
debug_call(symbol="...", args=[{"string": "abc"}])  # string argument
```

After the call, context is restored: debugging continues from the same place.
If a breakpoint or exception fires inside the call — `debug_call` returns
`outcome: "breakpoint"|"exception"` and does **not** restore context (the thread will
be stopped inside the called function — you can keep inspecting).

### 5. Catch a crash

```
debug_launch / debug_attach(pid)
debug_continue(timeout_seconds=...)
# on an unhandled exception: reason="exception", code+address in the stop info
debug_stack()       # who called the crashing code
debug_variables()   # state at the crash site
```

### 6. Attach to an already running application

```
debug_attach(pid=1234)
debug_set_breakpoint(...)
debug_continue(...)
```

## What expressions support (debug_eval)

- Registers: `eax`, `rip`, `dr0`…
- Variables by name (needs `.tds`): locals of the current procedure → globals;
  register variables are read from their registers (Win32 only)
- Object and record fields: `Self.qryProjects`, `Rec.Field1`
- Map symbols (addresses): `Unit.Func`, `&Unit.Func`
- Memory: `byte[addr]`, `word[addr]`, `dword[addr]`, `qword[addr]`, `ptr[addr]`
- Arithmetic, comparisons, logic, parentheses

Strings in `debug_variables` / `debug_globals` / `debug_fields` are returned as **text**;
in eval, strings are pointers (int) — get text via deref/utilities further down the field chain.

## Pitfalls

- `No .tds loaded` — check `debug_status`: the `tds` field must not be null.
  No file → rebuild with `-VT` / `DCC_DebugInfoInTds=true`.
- `No code mapped for file(line)` — the line has no code (empty, comment,
  stripped by the optimizer) or there is no detailed map. Check `debug_resolve`.
- Breakpoint at a function entry: home slots for parameters are not written yet
  (values may be zeros) — set the breakpoint on the first meaningful line.
- Win64: register variables are not decoded yet (null values in
  `debug_variables`); stack locals, globals, fields, and calls work.
- `debug_call` with `{"string": ...}`: the buffer is freed on return.
  If the callee keeps the pointer — the value dangles (known limitation).
- Win64 stack without frame pointers — heuristic (the `heuristic` flag in the response).
