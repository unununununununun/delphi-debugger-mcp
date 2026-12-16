# delphi-debugger-mcp

An MCP (Model Context Protocol) server for Delphi / Object Pascal in RAD Studio: it compiles and builds projects **and contains a full debugger engine** built directly on the Windows Debug API.

No RAD Studio IDE session, no IDE plugin, no `cdb`/`windbg` binaries needed. An AI agent (Cursor, Claude Code, any MCP client) can launch your application, set breakpoints in your Delphi source code, step through it, and inspect variables, object fields, registers, memory and the call stack — all through MCP tools.

## Features

### Compilation

- `compile` / `build` for `.dproj` (MSBuild, Debug/Release × Win32/Win64) and `.dpr` (`dcc32`/`dcc64`)
- `.dpr` builds always compile the exact file you pass and emit a detailed `.map` (`-GD -M`); `.dproj` builds pass `/p:DCC_MapFile=3`
- Structured diagnostics parsed from MSBuild and `dcc32` output (file, line, code, message), with automatic output decoding (UTF-8 / locale / cp1251 / cp866)
- Project auto-discovery in the configured project folder

### Debugger engine

Custom engine on the Win32 Debug API (ctypes: `CreateProcess` with `DEBUG_PROCESS`, `WaitForDebugEvent`/`ContinueDebugEvent`, `DebugActiveProcess` for attach):

- **Launch / attach / detach / terminate** — launch stops at the executable entry point, before user code
- **Breakpoints by Delphi source line**, by map symbol, or by raw address
  - software INT3 breakpoints
  - hardware breakpoints DR0–DR3: `hw_exec`, `hw_write`, `hw_read` (data watchpoints, sizes 1/2/4/8)
  - **conditional breakpoints** — an expression is evaluated on every hit, the process stops only when it is true
  - **on-hit actions** — `log` an expression, `set_register`, `write_memory`; `stop=false` keeps the process running and only logs hits
- **Stepping** — `step_into` (single instruction), `step_line` (run until the source line changes, like F8 in an IDE), `step_over` (skip calls via a temporary breakpoint, detected with capstone), `step_out`
- **Inspection at every stop**:
  - all registers (including DR0–DR7), register writes
  - process memory read (hex/ASCII dump) and write
  - threads, thread switching, loaded modules
  - call stack with module+symbol+file:line per frame
  - disassembly at any address (capstone)
- **Expression evaluator** — registers, symbols, memory dereferences (`byte[addr]`, `dword[addr]`, `ptr[addr]`, `&symbol`), arithmetic/comparison/logic, and variable names (below)

### Variables from `.tds` debug info

If a `.tds` file sits next to your executable (build with `dcc32 -VT` or `DCC_DebugInfoInTds=true`), the built-in TDS parser resolves **names**, not just addresses:

- **Globals by name** — `debug_globals` search with runtime addresses and live values
- **Locals and parameters of the current procedure** — `debug_variables`, stack slots read at `ebp+offset`, register variables read from their register (CV code from the TDS scope records)
- **Object/record fields** — dotted access in expressions (`Self.qryProjects`, `Self.dbGridProjects`) and the `debug_fields` tool (class fields include the VMT slot, record fields are addressed directly)
- **Strings decoded as text** — AnsiString/UnicodeString/WideString/ShortString values are shown as text in `debug_variables` / `debug_globals` / `debug_fields`, not as raw pointers

Without a `.tds` file the debugger still works fully — you just fall back to registers, addresses and memory expressions such as `dword[ebp-0x10]`.

### Debug symbols you need

| File | Provides | How to get it |
|---|---|---|
| `.map` (detailed) | segments, publics, file:line tables | `.dproj`: `DCC_MapFile=3` (the `compile` tool passes it); `.dpr`: `dcc32 -GD -M` |
| `.tds` | variable names, types, locals, fields | `dcc32 -VT` or `DCC_DebugInfoInTds=true` |

## Requirements

- Windows
- Python 3.10+
- RAD Studio with `dcc32`/`msbuild` discoverable via `PATH`, `DELPHI_PATH`, or `DELPHI_BIN_PATH` (developed and tested with RAD Studio 10.4 / Studio 20.0)

## Quick start

### Windows one-click installer

```bat
install.bat
```

Creates `.venv` in this folder, installs the package, detects RAD Studio, and registers the `delphi-debugger` MCP server in `%USERPROFILE%\.cursor\mcp.json` (other servers and comments in the file are preserved; a `.bak` backup is made first). `uninstall.bat` removes the entry and deletes the installer-created `.venv`. Afterwards reload MCP servers in your client (e.g. Settings > MCP > Reload in Cursor).

### Manual installation

```bash
pip install .
```

Then point your MCP client's stdio server command at the installed entry point:

```json
{
  "mcpServers": {
    "delphi-debugger": {
      "command": "delphi-debugger-mcp",
      "env": {
        "DELPHI_PATH": "C:\\Program Files (x86)\\Embarcadero\\Studio\\20.0",
        "DELPHI_BIN_PATH": "C:\\Program Files (x86)\\Embarcadero\\Studio\\20.0\\bin",
        "DELPHI_PROJECT_DIR": "C:\\path\\to\\your\\delphi\\project"
      }
    }
  }
}
```

Configuration via environment (or `--project-dir` / `--delphi-bin-path` CLI flags):

- `DELPHI_PROJECT_DIR` — folder with your application/project; the detailed `.map` (and `.tds`, when built) next to the exe is used for symbol and line resolution
- `DELPHI_BIN_PATH` — RAD Studio `bin` directory (takes precedence over `DELPHI_PATH\bin`)
- `DELPHI_PATH` — RAD Studio root; `bin` is derived from it

## Tools (34)

**Compilation**

- `compile` — Debug compile (`.dproj` via MSBuild, `.dpr` via `dcc32`)
- `build` — Release build

**Debugger session**

- `debug_check_environment`, `debug_status`, `debug_launch`, `debug_attach`, `debug_detach`, `debug_terminate`

**Execution control**

- `debug_continue`, `debug_interrupt`, `debug_step_into`, `debug_step_line`, `debug_step_over`, `debug_step_out`, `debug_call` (advanced: invoke a function in the stopped process without UI input; executes real code with side effects — see Autonomous runtime inspection)

**Breakpoints**

- `debug_set_breakpoint` — by address, map symbol, or file+line; kinds `soft`, `hw_exec`, `hw_write`, `hw_read`; optional `condition` expression, on-hit `actions`, `stop=false` for log-only hits
- `debug_breakpoint_list`, `debug_breakpoint_delete`, `debug_breakpoint_enable`, `debug_resolve`

**Inspection**

- `debug_registers`, `debug_set_register`, `debug_read_memory`, `debug_write_memory`
- `debug_eval` — expressions incl. variable names and dotted field access
- `debug_threads`, `debug_switch_thread`, `debug_stack`, `debug_modules`, `debug_disassemble`
- `debug_variables` — locals/params of the current procedure with live values (from `.tds`)
- `debug_globals` — globals matching a name pattern with addresses and values (from `.tds`)
- `debug_fields` — fields of an object/record variable with live values (from `.tds` types)
- `debug_find_procs` — search procedure symbols by name substring, with runtime addresses

## Typical agent session

1. `debug_launch` — the application starts and stops at its entry point
2. `debug_set_breakpoint` with `{"file": "frmProjects.pas", "line": 1127}`
3. `debug_continue` — drive the scenario: either call the handler directly with `debug_call` once stopped at a breakpoint, or let the user click through the UI; the breakpoint hits inside the event handler
4. `debug_variables` / `debug_fields` / `debug_eval {"expression": "Self.qryProjects"}` — inspect the live state
5. `debug_step_line` a few times to walk the handler line by line
6. `debug_detach` — the application keeps running, untouched

## Autonomous runtime inspection

The engine is not tied to a launch-and-click workflow. An agent can work with an **already running binary** end to end, without the IDE and without human input:

- `debug_attach` to a live process, or `debug_launch` and stop it before user code
- Explore what is inside: `debug_find_procs` locates functions by name in TDS/map symbols, `debug_globals` and `debug_read_memory` inspect data, modules and threads enumerate the loaded image
- Set observation points — software breakpoints by line/symbol/address, conditional breakpoints, and hardware watchpoints on memory reads/writes (`hw_write`/`hw_read`)
- Analyze internal state at any stop: variables and fields by name, strings as text, registers, full call stack with source lines, disassembly around the instruction pointer
- Drive scenarios programmatically where the target allows it (see `debug_call` below), step through the code the program actually executes, and detach leaving the process running

In other words: the agent treats the running application as an explorable system — symbols, memory and execution — rather than as a black box driven only through its UI.

> Note on `debug_call`: invoking a function executes real code in the target — arguments, object lifetimes and side effects are the caller's responsibility. It returns the register result and restores the stopped context when the call returns cleanly, but it is not a sandbox and arbitrary calls are not guaranteed safe. Treat it as an advanced tool: prefer breakpoints and inspection for unfamiliar code paths, and call functions whose contract you understand.

## Limitations

- **Win32 targets are fully supported and tested.** Core debugging (breakpoints, stepping, registers, memory, threads) also works for Win64 processes, and TDS globals, types, fields and record layouts decode on Win64 too — but **register-variable values on Win64 are not decoded yet (Win64 register symbol support is coming soon).** On Win64, stack traces without frame pointers are heuristic (flagged in the output).
- Variable/field names require the `.tds` file next to the executable; register variables are read on Win32 targets (CV register codes).
- Object fields are resolved through TDS type information; published RTTI properties are not evaluated.
- Values of string variables are decoded in the inspection tools; `debug_eval` always returns integers (read the pointer, then dereference).
- One debug session at a time per server process.
- Record field offsets are computed from member type sizes with natural alignment; packed records with unusual layouts may be misread.
- Windows only.

## Roadmap

- **Runtime invocation (in progress)** — `debug_call` already invokes functions inside the stopped process. Next: richer argument/return marshalling (records and classes passed by value/reference), calls on background threads, and safer argument lifetimes.
- **Automatic test generation** — the agent builds verification scenarios from the code and observed runtime behavior: find entry points, call them with generated inputs, assert on return values and side effects, and turn successful probes into repeatable tests.
- **Runtime feedback loop** — execution results (stop reasons, variable values, exceptions, call outcomes) flow back to the agent in structured form so it can plan the next step without human mediation, including event-stream notifications for breakpoint hits and exceptions.

## Development

```bash
pip install -e ".[dev]"
pytest tests
```

Layout: `src/delphi_mcp_server/` — `server.py` (MCP tools for compilation + registration), `debugger.py` (Win32 Debug API engine + `.map` parser), `tds.py` (Borland `.tds` parser), `main.py` (entry point).

## License

MIT

## Environment switches

| Variable | Default | Effect |
|---|---|---|
| DELPHI_MCP_READONLY | unset | 1 disables state-changing debugger tools: debug_write_memory, debug_set_register, breakpoint write actions (set_register / write_memory) and debug_call. They return a clear error instead. |
| DELPHI_CONTINUE_TIMEOUT | 30 | Default debug_continue timeout in seconds. On timeout the target keeps running (reason "running"); pass break_in=true to break into it instead. |
| DELPHI_BUILD_TIMEOUT | 1800 | Build timeout in seconds; the build is killed and exit code 124 is returned. |

debug_step_line steps over calls like IDE F8; debug_step_line(into=true) enters procedures with line info (F7). The build log defaults to <temp>/delphi-mcp/last_build.log (override with --log-file).
