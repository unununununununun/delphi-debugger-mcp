"""Tests for the Delphi compiler MCP server (fixes for the 1.0.1 batch)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from delphi_mcp_server.server import (
    DelphiMCPServer,
    decode_output,
    normalize_platform,
    parse_build_output,
)


def make_server(tmp_path: Path, **kwargs) -> DelphiMCPServer:
    kwargs.setdefault("log_file", tmp_path / "test_build.log")
    return DelphiMCPServer(**kwargs)


def find_studio_dir() -> Path | None:
    """Locate a RAD Studio installation on this machine, if any."""
    env = os.environ.get("DELPHI_PATH")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env))
    candidates.append(
        Path(r"C:\Program Files (x86)\Embarcadero\Studio\20.0")
    )
    for cand in candidates:
        if (cand / "bin" / "dcc32.exe").exists():
            return cand
    return None


STUDIO = find_studio_dir()
requires_studio = pytest.mark.skipif(
    STUDIO is None, reason="RAD Studio (dcc32.exe) not found on this machine"
)


# ---------------------------------------------------------------------------
# parse_build_output
# ---------------------------------------------------------------------------

def test_parse_dcc_error_format():
    # Real line captured from dcc32 33.0 output.
    diags = parse_build_output(
        "Bad.dpr(3) Error: E2003 Undeclared identifier: 'UndefinedSymbol'"
    )
    assert len(diags) == 1
    d = diags[0]
    assert d.severity == "error"
    assert d.file == "Bad.dpr"
    assert d.line == 3
    assert d.code == "E2003"
    assert "UndefinedSymbol" in d.message


def test_parse_msbuild_error_format():
    diags = parse_build_output(
        r"C:\proj\Unit1.pas(10,5): error E2003: Undeclared identifier: 'x'"
    )
    assert len(diags) == 1
    d = diags[0]
    assert (d.severity, d.line, d.column, d.code) == ("error", 10, 5, "E2003")


def test_parse_locationless_fatal():
    # Real line captured from dcc32 33.0 output.
    diags = parse_build_output("Fatal: F1030 Invalid compiler directive: '-GL'")
    assert len(diags) == 1
    assert diags[0].severity == "error"
    assert diags[0].code == "F1030"
    assert diags[0].file is None


def test_parse_warning_and_hint():
    diags = parse_build_output(
        "U.pas(7) Warning: W1002 Symbol 'Foo' is specific to a platform\n"
        "U.pas(9) Hint: H2077 Value assigned to 'y' never used\n"
        "17 lines, 0.03 seconds, 37944 bytes code, 15812 bytes data."
    )
    assert [d.severity for d in diags] == ["warning", "hint"]
    assert diags[0].code == "W1002"


def test_parse_ignores_noise_lines():
    assert parse_build_output("") == []
    assert parse_build_output("Embarcadero Delphi for Win32 compiler version 33.0") == []
    assert parse_build_output("DbgTarget.dpr(1)\rDbgTarget.dpr(16)") == []


# ---------------------------------------------------------------------------
# decode_output / normalize_platform
# ---------------------------------------------------------------------------

def test_decode_utf8_and_cp1251():
    # Cyrillic fixtures are intentional: Russian Windows ANSI (cp1251) output.
    assert decode_output("plain ascii".encode("utf-8")) == "plain ascii"
    assert decode_output("Привет".encode("cp1251")) == "Привет"
    assert decode_output(b"").strip() == ""


def test_decode_cp866_and_bom():
    # Cyrillic fixtures are intentional: OEM console code page (cp866).
    assert decode_output("Ошибка компиляции".encode("cp866")) == "Ошибка компиляции"
    assert decode_output(b"\xef\xbb\xbfok") == "ok"


def test_normalize_platform():
    assert normalize_platform(None) == "Win32"
    assert normalize_platform("win32") == "Win32"
    assert normalize_platform("WIN64") == "Win64"
    assert normalize_platform(" Win64 ") == "Win64"
    assert normalize_platform("garbage") == "Win32"


# ---------------------------------------------------------------------------
# _make_compile_command
# ---------------------------------------------------------------------------

def test_dproj_command_differs_debug_vs_release(tmp_path):
    server = make_server(tmp_path)
    server.find_rsvars = lambda: r"C:\Studio\bin\rsvars.bat"  # type: ignore[method-assign]
    server.find_msbuild = lambda: r"C:\Windows\MSBuild.exe"  # type: ignore[method-assign]
    proj = tmp_path / "App.dproj"

    debug_cmd, err = server._make_compile_command(proj, "Win32", "Debug")
    release_cmd, err2 = server._make_compile_command(proj, "Win64", "Release")

    assert err is None and err2 is None
    assert debug_cmd is not None and release_cmd is not None
    assert "/p:Config=Debug" in debug_cmd
    assert "/p:Platform=Win32" in debug_cmd
    assert "/p:Config=Release" in release_cmd
    assert "/p:Platform=Win64" in release_cmd
    assert debug_cmd != release_cmd
    # Detailed map (publics + line numbers) requested for the debugger.
    assert "/p:DCC_MapFile=3" in debug_cmd


def test_dpr_command_respects_given_path(tmp_path):
    server = make_server(tmp_path)
    server.find_delphi_compiler = (  # type: ignore[method-assign]
        lambda platform: (
            r"C:\Studio\bin\dcc64.exe" if platform == "Win64" else r"C:\Studio\bin\dcc32.exe"
        )
    )
    # Regression: the caller-specified .dpr must be compiled, not an
    # arbitrary sibling. put another .dpr next to it to prove the choice.
    (tmp_path / "Other.dpr").write_text("program Other; begin end.")
    target = tmp_path / "sub" / "MyApp.dpr"
    target.parent.mkdir(parents=True)
    target.write_text("program MyApp; begin end.")

    cmd, err = server._make_compile_command(target, "Win64", "Debug")
    assert err is None and cmd is not None
    assert cmd[1] == str(target)
    assert cmd[0].endswith("dcc64.exe")
    assert "-GD" in cmd and "-M" in cmd  # detailed map file for the debugger
    assert "-DDEBUG" in cmd

    cmd_rel, _ = server._make_compile_command(target, "Win32", "Release")
    assert cmd_rel is not None
    assert cmd_rel[0].endswith("dcc32.exe")
    assert "-DRELEASE" in cmd_rel


def test_unsupported_extension_error(tmp_path):
    server = make_server(tmp_path)
    cmd, err = server._make_compile_command(tmp_path / "x.txt", "Win32", "Debug")
    assert cmd is None
    assert err is not None and "Unsupported" in err


def test_missing_rsvars_error(tmp_path):
    server = make_server(tmp_path)
    server.find_rsvars = lambda: None  # type: ignore[method-assign]
    cmd, err = server._make_compile_command(tmp_path / "A.dproj", "Win32", "Debug")
    assert cmd is None
    assert err is not None and "rsvars" in err


# ---------------------------------------------------------------------------
# DELPHI_BIN_PATH resolution
# ---------------------------------------------------------------------------

def test_delphi_bin_path_takes_priority(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "dcc32.exe").write_bytes(b"")
    (bin_dir / "rsvars.bat").write_text("@echo off")
    monkeypatch.delenv("DELPHI_PATH", raising=False)
    monkeypatch.delenv("DELPHI_BIN_PATH", raising=False)
    server = make_server(tmp_path, delphi_bin_path=bin_dir)
    assert server.find_delphi_compiler("Win32") == str(bin_dir / "dcc32.exe")
    assert server.find_rsvars() == str(bin_dir / "rsvars.bat")
    assert bin_dir in server._delphi_bin_dirs()
    # Constructor must not leak configuration into the process env.
    assert "DELPHI_BIN_PATH" not in os.environ


def test_delphi_bin_path_from_env(tmp_path, monkeypatch):
    bin_dir = tmp_path / "custom_bin"
    bin_dir.mkdir()
    (bin_dir / "dcc64.exe").write_bytes(b"")
    monkeypatch.setenv("DELPHI_BIN_PATH", str(bin_dir))
    monkeypatch.delenv("DELPHI_PATH", raising=False)
    server = make_server(tmp_path)
    assert server.find_delphi_compiler("Win64") == str(bin_dir / "dcc64.exe")


# ---------------------------------------------------------------------------
# discover_project
# ---------------------------------------------------------------------------

def test_discover_prefers_dproj_in_root(tmp_path):
    (tmp_path / "A.dpr").write_text("program A; begin end.")
    (tmp_path / "B.dproj").write_text("<Project/>")
    server = make_server(tmp_path, project_dir=tmp_path)
    found = server.discover_project()
    assert found is not None and found.name == "B.dproj"


def test_discover_recursive_shallowest_first(tmp_path):
    deep = tmp_path / "a" / "b" / "Deep.dpr"
    deep.parent.mkdir(parents=True)
    deep.write_text("program Deep; begin end.")
    shallow = tmp_path / "z" / "Shallow.dpr"
    shallow.parent.mkdir(parents=True)
    shallow.write_text("program Shallow; begin end.")
    server = make_server(tmp_path, project_dir=tmp_path)
    found = server.discover_project()
    assert found == shallow


def test_discover_skips_venv_dir(tmp_path):
    venv_proj = tmp_path / ".venv" / "Hidden.dpr"
    venv_proj.parent.mkdir(parents=True)
    venv_proj.write_text("program Hidden; begin end.")
    server = make_server(tmp_path, project_dir=tmp_path)
    assert server.discover_project() is None


# ---------------------------------------------------------------------------
# Integration: real compiler builds (skipped without RAD Studio)
# ---------------------------------------------------------------------------

GOOD_DPR = """program GoodApp;

{$APPTYPE CONSOLE}

begin
  Writeln('hello');
end.
"""

BAD_DPR = """program BadApp;

begin
  UndefinedSymbol := 1;
end.
"""

MINIMAL_DPROJ = """<?xml version="1.0" encoding="utf-8"?>
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <ProjectGuid>{11111111-2222-3333-4444-555555555555}</ProjectGuid>
    <ProjectVersion>20.2</ProjectVersion>
    <MainSource>App.dpr</MainSource>
    <Base>True</Base>
    <Config Condition="'$(Config)'==''">Debug</Config>
    <Platform Condition="'$(Platform)'==''">Win32</Platform>
    <TargetedPlatforms>1</TargetedPlatforms>
    <AppType>Application</AppType>
    <FrameworkType>VCL</FrameworkType>
    <ProjectName>App</ProjectName>
    <DCC_DCCCompiler>DCC32</DCC_DCCCompiler>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Config)'=='Debug' and '$(Platform)'=='Win32'">
    <DCC_Optimization>False</DCC_Optimization>
    <DCC_ExeOutput>.\\$(Platform)\\$(Config)</DCC_ExeOutput>
    <DCC_DcuOutput>.\\$(Platform)\\$(Config)\\</DCC_DcuOutput>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Config)'=='Release' and '$(Platform)'=='Win32'">
    <DCC_ExeOutput>.\\$(Platform)\\$(Config)</DCC_ExeOutput>
    <DCC_DcuOutput>.\\$(Platform)\\$(Config)\\</DCC_DcuOutput>
  </PropertyGroup>
  <ItemGroup>
    <DelphiCompile Include="App.dpr">
      <MainSource>MainSource</MainSource>
    </DelphiCompile>
  </ItemGroup>
  <Import Project="$(BDS)\\Bin\\CodeGear.Delphi.Targets" />
</Project>
"""


@requires_studio
def test_compile_dpr_success_and_map(tmp_path):
    src = tmp_path / "GoodApp.dpr"
    src.write_text(GOOD_DPR)
    server = make_server(tmp_path, delphi_path=STUDIO)
    result = asyncio.run(server._compile_project(str(src), debug_build=True))
    assert result.startswith("Build OK"), result
    assert (tmp_path / "GoodApp.exe").exists()
    # -M must produce the detailed map the debugger depends on.
    map_text = (tmp_path / "GoodApp.map").read_text(errors="ignore")
    assert "Line numbers" in map_text


@requires_studio
def test_compile_dpr_failure_reports_parsed_error(tmp_path):
    src = tmp_path / "BadApp.dpr"
    src.write_text(BAD_DPR)
    server = make_server(tmp_path, delphi_path=STUDIO)
    result = asyncio.run(server._compile_project(str(src), debug_build=True))
    assert result.startswith("Build FAILED"), result
    assert "E2003" in result
    assert "BadApp.dpr(4)" in result


@requires_studio
def test_compile_dproj_debug_release_separate_outputs(tmp_path):
    (tmp_path / "App.dpr").write_text(GOOD_DPR.replace("GoodApp", "App"))
    (tmp_path / "App.dproj").write_text(MINIMAL_DPROJ)
    server = make_server(tmp_path, delphi_path=STUDIO)
    proj = str(tmp_path / "App.dproj")

    debug_result = asyncio.run(
        server._compile_project(proj, debug_build=True, platform="Win32")
    )
    assert debug_result.startswith("Build OK"), debug_result
    assert (tmp_path / "Win32" / "Debug" / "App.exe").exists()

    release_result = asyncio.run(
        server._compile_project(proj, debug_build=False, platform="Win32")
    )
    assert release_result.startswith("Build OK"), release_result
    assert (tmp_path / "Win32" / "Release" / "App.exe").exists()

    # Map forced by the server must contain line numbers (DCC_MapFile=3).
    map_text = (tmp_path / "Win32" / "Debug" / "App.map").read_text(errors="ignore")
    assert "Line numbers" in map_text


DPROJ_CFG = """<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <Config Condition="'$(Config)'==''">Debug</Config>
    <Platform Condition="'$(Platform)'==''">Win32</Platform>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Config)'=='Base' or '$(Base)'!=''">
    <Base>true</Base>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Config)'=='DebugFast' or '$(Cfg_3)'!=''">
    <Cfg_3>true</Cfg_3>
    <Base>true</Base>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Config)'=='Debug' or '$(Cfg_1)'!=''">
    <Cfg_1>true</Cfg_1>
    <Base>true</Base>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Config)'=='Release' or '$(Cfg_2)'!=''">
    <Cfg_2>true</Cfg_2>
    <Base>true</Base>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Base)'!=''">
    <DCC_ExeOutput>./$(Platform)/$(Config)</DCC_ExeOutput>
    <DCC_DcuOutput>./dcu/$(Platform)/$(Config)</DCC_DcuOutput>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Cfg_3)'!=''">
    <DCC_ExeOutput>./fast</DCC_ExeOutput>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Cfg_1)'!='' and '$(Platform)'=='Win64'">
    <DCC_ExeOutput>./bin64dbg</DCC_ExeOutput>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Cfg_2)'!=''">
    <DCC_ExeOutput>./rel</DCC_ExeOutput>
  </PropertyGroup>
</Project>
"""


def test_extract_output_dirs_evaluates_conditions(tmp_path):
    # Substring matching used to pick DebugFast for Debug and Win64
    # groups for Win32 builds.
    path = tmp_path / "App.dproj"
    path.write_text(DPROJ_CFG, encoding="utf-8")
    srv = make_server(tmp_path)
    assert srv.extract_output_dirs(path, "Win32", "Debug") == (
        "./$(Platform)/$(Config)", "./dcu/$(Platform)/$(Config)")
    assert srv.extract_output_dirs(path, "Win64", "Debug")[0] == "./bin64dbg"
    assert srv.extract_output_dirs(path, "Win32", "Release")[0] == "./rel"
    assert srv.extract_output_dirs(path, "Win32", "DebugFast")[0] == "./fast"


def test_msbuild_condition_subset():
    from delphi_mcp_server.server import _msbuild_condition as cond
    props = {"Config": "Debug", "Platform": "Win32"}
    assert cond("", props)
    assert cond("'$(Config)'=='debug'", props)
    assert not cond("'$(Config)'=='DebugFast'", props)
    assert cond("('$(Config)'=='Release' or '$(Platform)'=='Win32') and '$(X)'==''", props)
    assert not cond("Exists('foo')", props)


def test_default_log_file_not_in_cwd():
    # The server may be started in any folder; the log must not land there.
    srv = DelphiMCPServer()
    assert srv.log_file.parent.name == "delphi-mcp"
    assert srv.log_file.parent != Path.cwd()
