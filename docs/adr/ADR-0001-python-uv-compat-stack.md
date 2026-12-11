# ADR-0001: Python 3.13 + uv + Pydantic v2 Compat Stack

**Status:** Accepted  
**Date:** 2026-12-06  
**Scope:** Phase 0 + Phase 1 Compat MVP

## Context

AMS–AEGIS requires a runnable, strongly typed, zero-paid-dependency foundation that executes cleanly on local personal hardware (Windows, 12 GB VRAM / 32 GB RAM envelope) without assuming GPU clusters or external proprietary runtimes. The workspace path (`d:\#2\ams-aegis`) contains `#`, which can break naive URI-fragment-based tooling.

## Decision

1. Adopt **Python >= 3.13** managed by **uv** with `hatchling` and a standard `src/ams` package layout.
2. Use **Pydantic v2** (`>=2.10,<3.0`) for strict schema models (`extra="forbid"`, finite-float enforcement, Draft 2020-12 JSON Schema export), **PyYAML** + **jsonschema** for MaC validation, **FastAPI** + **uvicorn** + **httpx** for the C2 OpenAI-compatible proxy, and **Typer** for the CLI (`ams`).
3. Use built-in **SQLite** + **JSONL** (with `pathlib.Path` and plain filesystem paths, never unescaped `file://` URIs) for local state, MaC snapshots, and hash-chained audit logs.
4. Enforce **ruff** (`target-version = "py313"`) and **pytest** (`testpaths = ["tests"]` without hardcoded `.pytest_tmp`).

## Consequences

- Zero paid API keys or GPU clusters are needed to build, lint, or verify the entire system.
- `importlib.resources` bundles `src/ams/mac/schemas/*.json` directly in the wheel so validation works regardless of `cwd`.
- Every SQLite owner implements explicit `.close()` and context-manager cleanup to prevent Windows file-lock (`WinError 32`) leaks.
