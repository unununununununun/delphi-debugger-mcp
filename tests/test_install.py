"""Unit tests for install.py mcp.json editing."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "dmcp_install", Path(__file__).resolve().parent.parent / "install.py"
)
install = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(install)  # type: ignore[union-attr]

ENTRY = {"command": "C:\\x\\delphi-debugger-mcp.exe", "env": {"A": "1"}}


def test_upsert_strict_json_keeps_other_servers():
    text = json.dumps({"mcpServers": {"other": {"command": "o{}"}}, "x": 1})
    out = json.loads(install.upsert_config(text, "delphi", ENTRY))
    assert out["mcpServers"]["other"] == {"command": "o{}"}
    assert out["mcpServers"]["delphi"] == ENTRY
    assert out["x"] == 1


def test_upsert_empty_file():
    out = json.loads(install.upsert_config("", "delphi", ENTRY))
    assert out == {"mcpServers": {"delphi": ENTRY}}


def test_jsonc_falls_back_to_text_edit_and_keeps_comments():
    text = '{\n  // my servers\n  "mcpServers": {\n    "other": {"command": "o"},\n  }\n}\n'
    out = install.upsert_config(text, "delphi", ENTRY)
    assert "// my servers" in out
    assert '"delphi"' in out and '"other"' in out
    back = install.remove_config(out, "delphi")
    assert '"delphi"' not in back and "// my servers" in back


def test_remove_strict_json():
    text = install.upsert_config("", "delphi", ENTRY)
    out = json.loads(install.remove_config(text, "delphi"))
    assert out == {"mcpServers": {}}
    assert install.remove_config(text, "absent") == text
