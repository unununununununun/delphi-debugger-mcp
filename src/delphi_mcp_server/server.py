"""Delphi MCP Server implementation."""

from __future__ import annotations

import os

# With SystemRoot empty/missing, importing asyncio fails in
# _overlapped (WinError 10106). Restore it before asyncio import.
if not os.environ.get("SystemRoot"):
    os.environ["SystemRoot"] = r"C:\Windows"

import asyncio
import locale
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import logging
import xml.etree.ElementTree as ET

from mcp.server.fastmcp import FastMCP

from .debugger import register_debug_tools


@dataclass
class Diagnostic:
    """One compiler/MSBuild diagnostic line parsed from build output."""

    severity: str  # "error" | "warning" | "hint"
    message: str
    file: str | None = None
    line: int | None = None
    column: int | None = None
    code: str | None = None

    def format(self) -> str:
        """Render the diagnostic in the familiar file(line,col) form."""
        head = self.severity
        if self.code:
            head = f"{head} {self.code}"
        if self.file and self.line:
            loc = f"{self.file}({self.line}"
            if self.column:
                loc += f",{self.column}"
            loc += ")"
            return f"{loc}: {head}: {self.message}"
        if self.code:
            return f"{head}: {self.message}"
        return f"{head}: {self.message}"


# MSBuild format:
#   C:\path\Unit1.pas(10,5): error E2003: Undeclared identifier: 'x'
_MSBUILD_RE = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+)(?:,(?P<col>\d+))?\)\s*:\s*"
    r"(?P<kind>error|warning)\s*(?P<code>[A-Za-z]+\d+)?\s*:?\s*(?P<msg>.*)$",
    re.IGNORECASE,
)
# Direct dcc32/dcc64 format:
#   Bad.dpr(3) Error: E2003 Undeclared identifier: 'UndefinedSymbol'
_DCC_RE = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+)\)\s+"
    r"(?P<kind>error|warning|fatal|hint)\s*:\s*(?P<code>[A-Za-z]+\d+)?\s*(?P<msg>.*)$",
    re.IGNORECASE,
)
# Diagnostics without a location, e.g. compiler invocation errors:
#   Fatal: F1030 Invalid compiler directive: '-GL'
_NOLOC_RE = re.compile(
    r"^(?P<kind>error|warning|fatal|hint)\s*:\s*(?P<code>[A-Za-z]+\d+)?\s*(?P<msg>.*)$",
    re.IGNORECASE,
)


def _severity(kind: str) -> str:
    kind = kind.lower()
    return "error" if kind == "fatal" else kind


def parse_build_output(output: str) -> list[Diagnostic]:
    """Extract error/warning/hint diagnostics from compiler or MSBuild output.

    Handles both the MSBuild format (``file(line,col): error E0000: msg``)
    and the direct dcc32/dcc64 format (``file(line) Error: E0000 msg``),
    including location-less lines such as ``Fatal: F1030 ...``.
    """
    diagnostics: list[Diagnostic] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _MSBUILD_RE.match(line) or _DCC_RE.match(line)
        if m:
            g = m.groupdict()
            diagnostics.append(
                Diagnostic(
                    severity=_severity(g["kind"]),
                    message=g["msg"].strip(),
                    file=g.get("file"),
                    line=int(g["line"]) if g.get("line") else None,
                    column=int(g["col"]) if g.get("col") else None,
                    code=g.get("code"),
                )
            )
            continue
        m = _NOLOC_RE.match(line)
        if m:
            g = m.groupdict()
            diagnostics.append(
                Diagnostic(
                    severity=_severity(g["kind"]),
                    message=g["msg"].strip(),
                    code=g.get("code"),
                )
            )
    return diagnostics


def _cyrillic_score(text: str) -> int:
    """Cyrillic letters minus box-drawing/control characters."""
    good = sum(1 for c in text if "\u0410" <= c <= "\u044f" or c in "\u0401\u0451")
    bad = sum(
        1 for c in text
        if "\u2500" <= c <= "\u259f" or (ord(c) < 32 and c not in "\r\n\t")
    )
    return good - bad


def decode_output(data: bytes) -> str:
    """Decode subprocess output, tolerating the legacy Windows code pages.

    Delphi/MSBuild console output on a Russian Windows uses the OEM/ANSI
    code page (cp866/cp1251), not UTF-8. UTF-8 is tried first. Otherwise
    the locale encoding is not trusted blindly: a single-byte locale such
    as cp1252 (English Windows, Wine) never fails to decode and turned
    Russian messages into mojibake. The candidate yielding the most
    Cyrillic text wins; ties keep the locale encoding.
    """
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    encodings: list[str] = []
    for enc in (locale.getpreferredencoding(False), "cp1251", "cp866"):
        if enc and enc.lower() not in {e.lower() for e in encodings}:
            encodings.append(enc)
    best: tuple[int, str] | None = None
    for enc in encodings:
        try:
            text = data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
        score = _cyrillic_score(text)
        if best is None or score > best[0]:
            best = (score, text)
    if best is not None:
        return best[1]
    return data.decode("utf-8", errors="ignore")


def normalize_platform(platform: str | None) -> str:
    """Normalize a platform name to ``Win32`` or ``Win64`` (default Win32)."""
    return "Win64" if (platform or "").strip().lower() == "win64" else "Win32"



_MSB_TOKEN = re.compile(r"\s*(\(|\)|==|!=|'[^']*'|[A-Za-z]+)")


def _msbuild_condition(cond: str, props: dict[str, str]) -> bool:
    """Evaluate the MSBuild condition subset used in .dproj files:
    quoted strings with $(Prop) references, ==, !=, and, or, parentheses.
    Unknown syntax evaluates to False (the group is skipped)."""
    cond = cond.strip()
    if not cond:
        return True

    def expand(text: str) -> str:
        return re.sub(r"\$\((\w+)\)", lambda m: props.get(m.group(1), ""), text)

    tokens: list[str] = []
    pos = 0
    while pos < len(cond):
        m = _MSB_TOKEN.match(cond, pos)
        if not m:
            if cond[pos:].strip() == "":
                break
            return False
        tokens.append(m.group(1))
        pos = m.end()
    i = 0

    def peek() -> str | None:
        return tokens[i] if i < len(tokens) else None

    def take() -> str:
        nonlocal i
        i += 1
        return tokens[i - 1]

    def primary() -> bool:
        tok = take()
        if tok == "(":
            val = or_expr()
            if take() != ")":
                raise ValueError("missing )")
            return val
        if not tok.startswith("'"):
            raise ValueError(tok)
        left = expand(tok[1:-1])
        op = peek()
        if op in ("==", "!="):
            take()
            right_tok = take()
            if not right_tok.startswith("'"):
                raise ValueError(right_tok)
            right = expand(right_tok[1:-1])
            # MSBuild string comparison is case-insensitive.
            eq = left.lower() == right.lower()
            return eq if op == "==" else not eq
        return left.lower() == "true"

    def and_expr() -> bool:
        val = primary()
        while peek() is not None and peek().lower() == "and":
            take()
            rhs = primary()
            val = val and rhs
        return val

    def or_expr() -> bool:
        val = and_expr()
        while peek() is not None and peek().lower() == "or":
            take()
            rhs = and_expr()
            val = val or rhs
        return val

    try:
        result = or_expr()
        return result if i == len(tokens) else False
    except (ValueError, IndexError):
        return False

class DelphiMCPServer:
    """Delphi MCP Server for compiling Delphi/Object Pascal projects."""

    # Directories skipped by the recursive project auto-discovery.
    _DISCOVERY_EXCLUDED_DIRS = {
        ".git", ".venv", "__pycache__", "build", "node_modules", ".tmp",
    }

    def __init__(
        self,
        delphi_path: Path | None = None,
        log_file: Path | None = None,
        debug: bool = False,
        project_dir: Path | None = None,
        delphi_bin_path: Path | None = None,
    ):
        """Initialize the Delphi MCP Server.

        Args:
            delphi_path: Path to Delphi installation (overrides DELPHI_PATH env var)
            log_file: Path to log file (default: <temp>/delphi-mcp/last_build.log)
            debug: Enable debug logging
            project_dir: Default project folder used for auto-discovery.
                Overrides DELPHI_PROJECT_DIR env var; defaults to the
                current working directory.
            delphi_bin_path: Explicit RAD Studio ``bin`` folder - where the
                compiler, build tools and debugger components are taken
                from. Overrides DELPHI_BIN_PATH env var; when unset the
                bin folder is derived from DELPHI_PATH.
        """
        self.mcp = FastMCP(
            "delphi-debugger",
            instructions=(
                "Delphi debugger + compiler MCP server. Typical flow: "
                "debug_launch (or debug_attach), debug_set_breakpoint by "
                "file+line, debug_continue, then inspect with "
                "debug_variables/debug_fields/debug_eval/debug_stack and "
                "step with debug_step_line/debug_step_into/debug_step_over. "
                "Variable names require a .tds next to the exe (dcc32 -VT); "
                "file+line breakpoints require a detailed .map "
                "(DCC_MapFile=3 / dcc32 -GD -M). debug_call invokes a "
                "function in the stopped process without UI input. "
                "Always debug_detach when done; the process is frozen "
                "while stopped. One debug session at a time."
            ),
        )
        self.project_dir = project_dir

        # Dedicated logger with a file handler. logging.basicConfig is a
        # no-op when the root logger is already configured (e.g. by the
        # MCP framework), which silently dropped the build log before.
        # Default outside the CWD: an MCP client may start the server in
        # any folder (often the user's project root or System32).
        self.log_file = log_file or Path(tempfile.gettempdir()) / "delphi-mcp" / "last_build.log"
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger("delphi_mcp_server")
        self.logger.setLevel(logging.DEBUG if debug else logging.INFO)
        self.logger.propagate = False
        if not any(
            isinstance(h, logging.FileHandler)
            and getattr(h, "baseFilename", "") == str(self.log_file)
            for h in self.logger.handlers
        ):
            handler = logging.FileHandler(self.log_file, encoding="utf-8")
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(message)s")
            )
            self.logger.addHandler(handler)

        # Paths are kept on the instance (env vars are only read as a
        # fallback). Mutating os.environ here would leak one server
        # instance's configuration into every other instance/test.
        self.delphi_path = delphi_path
        self.delphi_bin_path = delphi_bin_path

        # Register tools
        self._register_tools()
        register_debug_tools(self.mcp, self)

    def _project_dir(self) -> Path:
        """Resolve the effective project directory.

        Priority: explicit constructor argument, DELPHI_PROJECT_DIR env var,
        then the current working directory (evaluated at call time).
        """
        if self.project_dir is not None:
            return Path(self.project_dir)
        env_dir = os.environ.get("DELPHI_PROJECT_DIR")
        if env_dir:
            return Path(env_dir)
        return Path.cwd()

    def _delphi_bin_dirs(self) -> list[Path]:
        """RAD Studio bin folders to search for toolchain executables.

        Priority: explicit DELPHI_BIN_PATH (constructor arg or env var,
        where dcc32/dcc64/msbuild/rsvars and debugger components live),
        then DELPHI_PATH and DELPHI_PATH\\bin. Duplicates are removed.
        """
        dirs: list[Path] = []

        def add(p: Path | None) -> None:
            if p is not None and p not in dirs:
                dirs.append(p)

        if self.delphi_bin_path is not None:
            add(Path(self.delphi_bin_path))
        env_bin = os.environ.get("DELPHI_BIN_PATH")
        if env_bin:
            add(Path(env_bin))
        roots: list[str] = []
        if self.delphi_path is not None:
            roots.append(str(self.delphi_path))
        env_root = os.environ.get("DELPHI_PATH")
        if env_root:
            roots.append(env_root)
        for root in roots:
            root_path = Path(root)
            if root_path.name.lower() == "bin":
                add(root_path)
            else:
                add(root_path / "bin")
                add(root_path)
        return dirs

    def _register_tools(self) -> None:
        """Register MCP tools."""

        @self.mcp.tool()
        async def compile(
            project: str | None = None,
            platform: str | None = None,
        ) -> str:
            """Compile Delphi project (.dpr or .dproj) in Debug configuration.

            For .dproj projects this runs MSBuild with /p:Config=Debug, so
            the result differs from the Release `build` tool.

            Args:
                project: Path to project file (.dproj/.dpr) or to a folder
                    containing one. If omitted, searches the project
                    directory (see DELPHI_PROJECT_DIR).
                platform: "Win32" (default) or "Win64".

            Returns:
                Compilation result with error/warning summary.
            """
            return await self._compile_project(
                project, debug_build=True, platform=platform
            )

        @self.mcp.tool()
        async def build(
            project: str | None = None,
            platform: str | None = None,
        ) -> str:
            """Build project in Release configuration.

            For .dproj projects this runs MSBuild with /p:Config=Release.

            Args:
                project: Path to project file (.dproj/.dpr) or to a folder
                    containing one. If omitted, searches the project
                    directory (see DELPHI_PROJECT_DIR).
                platform: "Win32" (default) or "Win64".

            Returns:
                Build result with error/warning summary.
            """
            return await self._compile_project(
                project, debug_build=False, platform=platform
            )

    def find_delphi_compiler(self, platform: str) -> str | None:
        """Find Delphi compiler executable for the specified platform."""
        exe = "dcc32.exe" if platform.lower() == "win32" else "dcc64.exe"
        # Configured bin folders first (DELPHI_BIN_PATH / DELPHI_PATH)
        for base in self._delphi_bin_dirs():
            cand = base / exe
            if cand.exists():
                return str(cand)
        # Fallback to PATH
        for p in os.environ.get("PATH", "").split(os.pathsep):
            cand = Path(p) / exe
            if cand.exists():
                return str(cand)
        return None

    def find_msbuild(self) -> str | None:
        """Locate MSBuild.exe next to dcc32.exe/dcc64.exe or in PATH."""
        # Configured bin folders first (DELPHI_BIN_PATH / DELPHI_PATH)
        for base in self._delphi_bin_dirs():
            cand = base / "msbuild.exe"
            if cand.exists():
                return str(cand)
        # Try RAD Studio bin
        for plat in ("Win32", "Win64"):
            comp = self.find_delphi_compiler(plat)
            if comp:
                cand = Path(comp).with_name("msbuild.exe")
                if cand.exists():
                    return str(cand)
        # Fallback PATH
        for p in os.environ.get("PATH", "").split(os.pathsep):
            cand = Path(p) / "msbuild.exe"
            if cand.exists():
                return str(cand)
        # .NET Framework MSBuild (this is what rsvars.bat puts on PATH)
        windir = os.environ.get("WINDIR", r"C:\Windows")
        for framework in ("Framework64", "Framework"):
            cand = (
                Path(windir) / "Microsoft.NET" / framework
                / "v4.0.30319" / "MSBuild.exe"
            )
            if cand.exists():
                return str(cand)
        return None

    def find_rsvars(self) -> str | None:
        """Locate rsvars.bat using DELPHI_BIN_PATH/DELPHI_PATH or compiler location."""
        # First, configured bin folders
        for base in self._delphi_bin_dirs():
            cand = base / "rsvars.bat"
            if cand.exists():
                return str(cand)
        # Next, same dir where dcc32 was found
        comp = self.find_delphi_compiler("Win32") or self.find_delphi_compiler("Win64")
        if comp:
            cand = Path(comp).with_name("rsvars.bat")
            if cand.exists():
                return str(cand)
        return None

    def discover_project(self, search_dir: Path | None = None) -> Path | None:
        """Find a .dproj or .dpr project under the project directory.

        The search directory itself is checked first (non-recursive);
        only then does it walk subdirectories, skipping build/venv/cache
        folders and ordering results deterministically (shallowest,
        then by name), so the pick never depends on filesystem order.
        """
        base = Path(search_dir) if search_dir is not None else self._project_dir()
        if not base.is_dir():
            return None
        for ext in ("*.dproj", "*.dpr"):
            matches = sorted(base.glob(ext), key=lambda p: p.name.lower())
            if matches:
                return matches[0]
        candidates: list[Path] = []
        for root, dirs, files in os.walk(base):
            dirs[:] = [
                d for d in dirs
                if d.lower() not in self._DISCOVERY_EXCLUDED_DIRS
                and not d.startswith(".")
            ]
            for name in files:
                if name.lower().endswith((".dproj", ".dpr")):
                    candidates.append(Path(root) / name)
        if not candidates:
            return None
        candidates.sort(
            key=lambda p: (
                len(p.relative_to(base).parts),
                0 if p.suffix.lower() == ".dproj" else 1,
                str(p).lower(),
            )
        )
        return candidates[0]

    async def run_subprocess(
        self, cmd: list[str], cwd: Path | None = None,
        timeout_s: float | None = None,
    ) -> tuple[int, str]:
        """Run subprocess and return exit code and output.

        A hung compiler/MSBuild (license dialog, file lock) used to block
        the tool call forever; the process is killed after timeout_s
        (default DELPHI_BUILD_TIMEOUT or 1800 s).
        """
        if timeout_s is None:
            timeout_s = float(os.environ.get("DELPHI_BUILD_TIMEOUT", "1800"))
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(cwd) if cwd is not None else None,
        )
        try:
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout_s)
        except asyncio.TimeoutError:
            proc.kill()
            stdout_bytes, _ = await proc.communicate()
            output = decode_output(stdout_bytes or b"")
            return 124, output + f"\nERROR: build timed out after {timeout_s:.0f} s"
        output = decode_output(stdout_bytes)
        return proc.returncode, output

    def extract_output_dirs(self, dproj_path: Path, platform: str, config: str) -> tuple[str | None, str | None]:
        """Parse .dproj and return (exe_output, dcu_output) for given platform and config.

        PropertyGroups are evaluated in document order like MSBuild does,
        so the Base/Cfg_1/Cfg_1_Win32 indirection of IDE projects resolves
        correctly. Substring matching on Condition picked the wrong group
        (e.g. 'Debug' inside 'DebugFast', or any group naming Win32).
        """
        tree = ET.parse(dproj_path)
        root = tree.getroot()
        ns = {'msb': 'http://schemas.microsoft.com/developer/msbuild/2003'}
        groups = root.findall('msb:PropertyGroup', ns)
        props: dict[str, str] = {"Config": config, "Platform": platform}
        # IDE projects set <Base>true</Base> inside the Cfg_N groups that
        # follow the Base_* declarations, so one ordered pass misses them;
        # repeat until the flags settle (later groups still override).
        for _ in range(5):
            before = dict(props)
            for pg in groups:
                if not _msbuild_condition(pg.attrib.get('Condition', ''), props):
                    continue
                for child in pg:
                    if not isinstance(child.tag, str):
                        continue  # XML comments
                    name = child.tag.split('}')[-1]
                    if not _msbuild_condition(child.attrib.get('Condition', ''), props):
                        continue
                    # Raw text for output paths (callers expand
                    # $(Platform)/$(Config)); flags only need to be non-empty.
                    props[name] = (child.text or "").strip()
            props["Config"], props["Platform"] = config, platform
            if props == before:
                break
        exe_output = props.get("DCC_ExeOutput") or None
        dcu_output = props.get("DCC_DcuOutput") or None
        return exe_output, dcu_output

    def _make_compile_command(
        self, proj_path: Path, platform: str, config: str
    ) -> tuple[list[str] | None, str | None]:
        """Build the compile command for a project file.

        Returns:
            (command, None) on success or (None, error_message) when the
            required toolchain piece (rsvars.bat / compiler) is missing.
        """
        if proj_path.suffix.lower() == ".dproj":
            rsvars = self.find_rsvars()
            if not rsvars:
                return None, "ERROR: rsvars.bat not found (check DELPHI_PATH)"
            # Config/Platform MUST be passed explicitly: without them
            # MSBuild silently uses the project defaults, which made the
            # Debug `compile` tool and the Release `build` tool identical.
            msbuild = self.find_msbuild() or "msbuild.exe"
            cmd = [
                "cmd", "/c",
                "call", rsvars, "&&",
                msbuild, str(proj_path), "/t:Build",
                f"/p:Config={config}",
                f"/p:Platform={platform}",
                # DCC_MapFile=3 is the detailed map (publics + line
                # numbers); the debugger resolves symbols/lines from it.
                # Values verified against RAD Studio 10.4 targets:
                # 1 = segments only, 2 = +publics, 3 = +line numbers.
                "/p:DCC_MapFile=3",
            ]
            if config.lower() == "debug":
                # Variable names need the .tds next to the exe.
                cmd.append("/p:DCC_DebugInfoInTds=true")
            return cmd, None

        if proj_path.suffix.lower() != ".dpr":
            return None, (
                f"ERROR: Unsupported project file type: {proj_path.name} "
                "(expected .dproj or .dpr)"
            )

        # For .dpr the exact file the caller asked for is compiled (the
        # previous implementation ignored it and picked an arbitrary
        # sibling .dpr). Win64 uses dcc64.exe.
        compiler = self.find_delphi_compiler(platform)
        if not compiler:
            return None, f"ERROR: Delphi compiler for {platform} not found"
        cmd = [compiler, str(proj_path)]
        # -GD -M generates a detailed .map file (publics + line numbers)
        # next to the exe; the debugger tools rely on it for symbol/line
        # resolution. Verified against dcc32 10.4: -M alone emits no map
        # file at all, -GD is required as well.
        cmd.append("-GD")
        cmd.append("-M")
        if config.lower() == "release":
            cmd.append("-DRELEASE")
        else:
            # Debug build usable by the debugger tools: .tds for variable
            # names (-VT), debug info, no optimization (locals stay on the
            # stack instead of registers) and stack frames for debug_stack.
            cmd += ["-DDEBUG", "-VT", "-$D+", "-$L+", "-$O-", "-$W+"]
        return cmd, None

    async def _compile_project(
        self,
        project: str | None = None,
        *,
        debug_build: bool = True,
        platform: str | None = None,
    ) -> str:
        """Internal method to compile Delphi project."""
        # Auto-discover project if not provided (or a folder was given)
        if not project:
            discovered = self.discover_project()
            if not discovered:
                return (
                    "ERROR: No Delphi project (.dpr/.dproj) found in "
                    f"{self._project_dir()}"
                )
            project = str(discovered)

        proj_path = Path(project)
        if proj_path.is_dir():
            discovered = self.discover_project(proj_path)
            if not discovered:
                return f"ERROR: No Delphi project (.dpr/.dproj) found in {project}"
            proj_path = discovered
        if not proj_path.exists():
            return f"ERROR: Project file not found: {project}"

        platform = normalize_platform(platform)
        config = "Debug" if debug_build else "Release"

        cmd, error = self._make_compile_command(proj_path, platform, config)
        if error is not None or cmd is None:
            return error or "ERROR: Failed to build compile command"

        exit_code, output = await self.run_subprocess(
            cmd, cwd=proj_path.parent
        )
        self.logger.info("Run %s", " ".join(cmd))
        self.logger.info(output)

        # Build summary from real diagnostics (MSBuild and dcc formats)
        diagnostics = parse_build_output(output)
        errors = [d for d in diagnostics if d.severity == "error"]
        warns = [d for d in diagnostics if d.severity == "warning"]
        hints = [d for d in diagnostics if d.severity == "hint"]
        header = f"({platform}/{config})"
        if exit_code == 0:
            lines = [
                f"Build OK {header}. Errors: 0. Warnings: {len(warns)}. "
                f"Hints: {len(hints)}."
            ]
            # Report .dproj output dirs so callers can locate the exe
            if proj_path.suffix.lower() == ".dproj":
                try:
                    exe_output, dcu_output = self.extract_output_dirs(
                        proj_path, platform, config
                    )
                except (ET.ParseError, OSError):
                    exe_output, dcu_output = None, None
                if exe_output:
                    lines.append(f"ExeOutput: {exe_output}")
                if dcu_output:
                    lines.append(f"DcuOutput: {dcu_output}")
            lines.append(f"Full log: {self.log_file}")
            return "\n".join(lines)

        preview = "\n".join(d.format() for d in errors[:10])
        if not preview:
            # No structured diagnostics: fall back to the raw tail so the
            # failure reason is still visible to the caller.
            tail = [l for l in output.splitlines() if l.strip()]
            preview = "\n".join(tail[-10:])
        return (
            f"Build FAILED {header} (exit {exit_code}). "
            f"Errors: {len(errors)}. Warnings: {len(warns)}.\n"
            f"{preview}\nFull log: {self.log_file}"
        )

    def _toolchain_info(self) -> dict[str, Any]:
        """Resolved Delphi toolchain locations for debug_check_environment."""
        return {
            "bin_dirs": [str(p) for p in self._delphi_bin_dirs()],
            "DELPHI_PATH": (
                str(self.delphi_path) if self.delphi_path
                else os.environ.get("DELPHI_PATH")
            ),
            "DELPHI_BIN_PATH": (
                str(self.delphi_bin_path) if self.delphi_bin_path
                else os.environ.get("DELPHI_BIN_PATH")
            ),
            "DELPHI_PROJECT_DIR": str(self._project_dir()),
            "dcc32": self.find_delphi_compiler("Win32"),
            "dcc64": self.find_delphi_compiler("Win64"),
            "rsvars": self.find_rsvars(),
            "msbuild": self.find_msbuild(),
        }

    def run_stdio(self) -> None:
        """Run server with stdio transport."""
        self.mcp.run(transport="stdio")

    def run_http(self, host: str = "localhost", port: int = 8080) -> None:
        """Run server with HTTP transport."""
        # FastMCP 1.x run() accepts only stdio/sse/streamable-http and no
        # host/port arguments; those live in settings.
        self.mcp.settings.host = host
        self.mcp.settings.port = port
        self.mcp.run(transport="streamable-http")
