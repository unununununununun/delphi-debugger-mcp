"""Installer/uninstaller for the delphi-debugger MCP server.

Usage:
    python install.py install     (or run install.bat)
    python install.py uninstall   (or run uninstall.bat)

Install creates .venv in this folder, pip-installs the package into
it, detects the RAD Studio bin folder, and registers the
"delphi-debugger" server in the user Cursor MCP config
(%USERPROFILE%\\.cursor\\mcp.json), preserving other servers and
comments. Uninstall removes the config entry and deletes the .venv
created by the installer (marker file present), or pip-uninstalls
the package from a pre-existing venv.

Standard library only. Environment override for the MCP config path:
CURSOR_MCP_JSON.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
MARKER = VENV / ".delphi-debugger-installed"
SERVER_KEY = "delphi-debugger"
EXE_NAME = "delphi-debugger-mcp.exe"


def log(msg: str) -> None:
    print(msg, flush=True)


def run(cmd, **kw) -> subprocess.CompletedProcess:
    log("+ " + " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, text=True, **kw)


# -- JSONC-safe config surgery ---------------------------------------------
# The user mcp.json may contain // comments; never reformat the whole
# file - locate the entry by brace matching (string/comment aware)
# and splice text.


def _scan_span(text: str, brace_pos: int) -> int:
    """Index just past the matching '}' for the '{' at brace_pos."""
    depth = 0
    i = brace_pos
    in_str = False
    in_comment = False
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_comment:
            if ch == "\n":
                in_comment = False
        elif in_str:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == "/" and nxt == "/":
            in_comment = True
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("unbalanced braces in mcp.json")


def _entry_span(text: str, key: str):
    """(start, end) of '"key": {...}' entry inside mcpServers, or None."""
    kpos = text.find(f'"{key}"')
    if kpos < 0:
        return None
    brace = text.find("{", kpos)
    if brace < 0:
        return None
    return kpos, _scan_span(text, brace)


def _servers_brace(text: str) -> int:
    """Position of the '{' opening the mcpServers object."""
    kpos = text.find('"mcpServers"')
    if kpos < 0:
        raise ValueError("no mcpServers object in mcp.json")
    return text.find("{", kpos)


def remove_entry(text: str, key: str) -> str:
    span = _entry_span(text, key)
    if span is None:
        return text
    start, end = span
    # Swallow one adjacent comma (prefer the following one).
    j = end
    while j < len(text) and text[j] in " \t\r\n":
        j += 1
    if j < len(text) and text[j] == ",":
        end = j + 1
    else:
        j = start - 1
        while j >= 0 and text[j] in " \t\r\n":
            j -= 1
        if j >= 0 and text[j] == ",":
            start = j
    return text[:start] + text[end:]


def upsert_entry(text: str, key: str, entry_obj: dict) -> str:
    raw = json.dumps(entry_obj, indent=2).splitlines()
    raw[0] = f'"{key}": ' + raw[0]
    # Indent entry lines to sit inside mcpServers (cosmetic).
    entry_text = "\n".join("    " + line for line in raw)
    if text.strip() == "":
        return '{\n  "mcpServers": {\n' + entry_text + "\n  }\n}\n"
    text = remove_entry(text, key)
    open_pos = _servers_brace(text)
    close_pos = _scan_span(text, open_pos) - 1  # at the closing '}'
    inner = text[open_pos + 1:close_pos].strip()
    if inner:
        insert = ",\n" + entry_text + "\n  "
    else:
        insert = "\n" + entry_text + "\n  "
    return text[:close_pos] + insert + text[close_pos:]


def _strict_json(text: str):
    """mcp.json as a dict when it is strict JSON, else None (comments,
    trailing commas or other JSONC that json cannot round-trip)."""
    if text.strip() == "":
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    servers = data.get("mcpServers", {})
    return data if isinstance(servers, dict) else None


def _dump_json(data: dict) -> str:
    # ensure_ascii=False + latin1 I/O keeps non-ASCII bytes unchanged.
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


_JSONC_WARNING = ("WARNING: mcp.json is not strict JSON (comments or trailing "
                  "commas?); editing it as text, a .bak backup is kept")


def upsert_config(text: str, key: str, entry_obj: dict) -> str:
    """Insert/replace the server entry. Strict JSON is edited through the
    json module (the text scanner can be fooled by braces in strings);
    JSONC falls back to the comment-preserving text edit."""
    data = _strict_json(text)
    if data is None:
        log(_JSONC_WARNING)
        return upsert_entry(text, key, entry_obj)
    data.setdefault("mcpServers", {})[key] = entry_obj
    return _dump_json(data)


def remove_config(text: str, key: str) -> str:
    data = _strict_json(text)
    if data is None:
        log(_JSONC_WARNING)
        return remove_entry(text, key)
    servers = data.get("mcpServers", {})
    if key not in servers:
        return text
    del servers[key]
    return _dump_json(data)


def config_path() -> Path:
    override = os.environ.get("CURSOR_MCP_JSON")
    if override:
        return Path(override)
    return Path.home() / ".cursor" / "mcp.json"


def read_config(path: Path) -> str:
    # latin1 decoding is byte-preserving: the text surgery below
    # never corrupts non-UTF8 bytes (e.g. cp1251 comments) elsewhere
    # in the file. The inserted entry itself is pure ASCII.
    if path.exists():
        return path.read_bytes().decode("latin1")
    return ""


def write_config(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_suffix(path.suffix + ".bak")
        shutil.copyfile(path, backup)
        log(f"backup: {backup}")
    path.write_bytes(text.encode("latin1"))


# -- Delphi detection -------------------------------------------------------


def detect_delphi() -> tuple[str | None, str | None]:
    """Return (DELPHI_PATH, DELPHI_BIN_PATH) best-effort."""
    candidates: list[Path] = []
    roots = [
        Path(r"C:\Program Files (x86)\Embarcadero\Studio"),
        Path(r"C:\Program Files\Embarcadero\Studio"),
    ]
    for root in roots:
        if root.is_dir():
            for ver in sorted(root.iterdir(), reverse=True):
                if (ver / "bin" / "dcc32.exe").exists():
                    candidates.append(ver)
    if candidates:
        studio = candidates[0]
        return str(studio), str(studio / "bin")
    dcc = shutil.which("dcc32.exe")
    if dcc:
        bin_dir = Path(dcc).parent
        return str(bin_dir.parent), str(bin_dir)
    return None, None


# -- install / uninstall ----------------------------------------------------


def venv_python() -> Path:
    return VENV / "Scripts" / "python.exe"


def kill_servers() -> None:
    proc = subprocess.run(
        ["taskkill", "/F", "/IM", EXE_NAME],
        capture_output=True, text=True,
    )
    if proc.returncode == 0:
        log("stopped running delphi-debugger server process(es)")


def do_install(editable: bool = False) -> int:
    if sys.version_info < (3, 10):
        log("ERROR: Python 3.10+ is required "
            f"(found {sys.version_info.major}.{sys.version_info.minor})")
        return 2
    kill_servers()
    if not venv_python().exists():
        r = run([sys.executable, "-m", "venv", str(VENV)])
        if r.returncode != 0:
            log("ERROR: failed to create .venv")
            return r.returncode
    else:
        log(f"reusing existing venv: {VENV}")
    vpy = venv_python()
    run([str(vpy), "-m", "pip", "install", "--upgrade", "pip"])
    # --editable keeps the venv pointing at this checkout, so source edits
    # take effect after an MCP reload without reinstalling.
    pip_target = ["-e", "."] if editable else ["."]
    r = run([str(vpy), "-m", "pip", "install", *pip_target], cwd=ROOT)
    if r.returncode != 0:
        log("ERROR: pip install failed")
        return r.returncode
    MARKER.write_text("installed by install.py\n", encoding="utf-8")

    delphi_path, delphi_bin = detect_delphi()
    env: dict[str, str] = {}
    if delphi_path:
        env["DELPHI_PATH"] = delphi_path
    if delphi_bin:
        env["DELPHI_BIN_PATH"] = delphi_bin
    env["DELPHI_PROJECT_DIR"] = str(ROOT)
    entry = {
        "command": str(vpy.parent / EXE_NAME),
        "env": env,
    }
    cfg = config_path()
    text = read_config(cfg)
    new_text = upsert_config(text, SERVER_KEY, entry)
    write_config(cfg, new_text)
    log("")
    log(f"Installed '{SERVER_KEY}' into {cfg}")
    log(f"  command: {entry['command']}")
    log("Now reload MCP servers in Cursor (Settings > MCP > Reload).")
    return 0


def do_uninstall() -> int:
    kill_servers()
    cfg = config_path()
    if cfg.exists():
        text = read_config(cfg)
        new_text = remove_config(text, SERVER_KEY)
        if new_text != text:
            write_config(cfg, new_text)
            log(f"removed '{SERVER_KEY}' from {cfg}")
    if MARKER.exists():
        log(f"deleting installer-created venv: {VENV}")
        shutil.rmtree(VENV, ignore_errors=True)
    elif venv_python().exists():
        run([str(venv_python()), "-m", "pip", "uninstall", "-y",
             "delphi-debugger-mcp"])
        log("kept pre-existing .venv (only the package was uninstalled)")
    else:
        log("no .venv found; nothing else to remove")
    log("Uninstall complete.")
    return 0


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a not in ("-e", "--editable")]
    editable = len(args) != len(argv) - 1
    mode = args[0] if args else "install"
    if mode == "install":
        return do_install(editable)
    if mode == "uninstall":
        return do_uninstall()
    log(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
