# English-only sweep (2026-12-24)

## Goal

Make all user-, agent-, and MCP-client-facing text in this repository English-only
for an international audience (Reddit, HOL Guard contribution, etc.).

## Findings

- `AGENTS.md` (added in `ed4fff5`) was entirely Russian — translated to English.
- FastMCP `instructions` in `src/delphi_mcp_server/server.py` were already English
  (added in the same commit as AGENTS.md).
- Tool descriptions, README, CLI help, packaging metadata, and comments were already English.
- Full-repo Cyrillic sweep (`[\u0400-\u04FF]`) found only:
  1. `AGENTS.md` — fixed
  2. `tests/test_server.py` — kept (see exceptions)

## Intentional Cyrillic exceptions

| File | Why |
|------|-----|
| `tests/test_server.py` (`test_decode_utf8_and_cp1251`, `test_decode_cp866_and_bom`) | Exercises `decode_output()` against real Russian Windows code pages (cp1251 / cp866). Removing the Cyrillic payloads would weaken encoding coverage. |

## Policy going forward

Do not add Russian (or other non-English natural language) to docs, agent instructions,
tool/parameter descriptions, error/log/CLI messages, or packaging metadata.
Keep Cyrillic only in encoding/Unicode test fixtures, with an English comment explaining why.
