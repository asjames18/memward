# Built here vs. borrowed

[← Back to README](../README.md)

## Built here vs. borrowed

MemWard adds the write-time provenance policy and verdicts, slot pins and
trust ladder, SQLite-backed memory/audit/quarantine/checkpoint/rollback logic,
trusted-local and playground APIs, authenticated pilot ledger and reconciler,
Python SDK and adapters, operator console, local LangGraph procurement
workflow, offline benchmark harnesses, and S15 local recording tooling. MemWard
is not a fork of LangGraph, Mem0, or OWASP Agent Memory Guard, and does not
present upstream components as its own work.

MemWard uses the following external components under their own licenses:

- **Python and SQLite:** Python 3.11+ and the Python standard library,
  including `sqlite3` and `unittest`; SQLite for local stores, ledgers,
  checkpoints, and temporary test/benchmark databases.
- **LangGraph:** [LangGraph](https://github.com/langchain-ai/langgraph), from
  LangChain, under the MIT License, provides the graph runtime for the optional
  procurement reference and the SQLite store used by the isolated pilot. The
  pinned optional environment also includes `langgraph-checkpoint-sqlite` for
  SQLite-backed graph checkpoint support. LangGraph, its SQLite store, and its
  checkpoint packages remain upstream works; MemWard's own rollback checkpoints
  and pilot snapshots are separate MemWard SQLite logic.
- **Pydantic AI:** [Pydantic AI](https://github.com/pydantic/pydantic-ai), from
  the Pydantic team under the MIT License, provides the optional S19 agent
  runtime and deterministic `FunctionModel`.
- **AnyIO, Starlette, and LangSmith Python SDK:** AnyIO provides the pilot
  request timeout for reading request bodies; Starlette provides HTTP request
  and JSON response handling for the isolated pilot; and the LangSmith Python
  SDK provides local tracing control for the LangGraph reference workflow,
  with tracing disabled.
- **Runtime dependencies:** FastAPI, Pydantic, HTTPX, and Uvicorn, as declared
  in `pyproject.toml`; setuptools for packaging.
- **Recording tools:** Playwright controlling an installed Chromium browser,
  with FFmpeg and ffprobe for local capture assembly and validation. These are
  optional S15 recording tools, not runtime dependencies.
- **Mem0:** a compatibility target only. The thin `Mem0Shim` wraps a
  caller-supplied object; Mem0 is not a runtime dependency and no live Mem0
  service is used by the offline tests or demo.

The MIT License in this repository covers MemWard's original code only. It does
not relicense, replace, or change the license terms of LangGraph, LangChain,
SQLite, FastAPI, Pydantic, HTTPX, Uvicorn, setuptools, Playwright, Chromium,
FFmpeg, Mem0, or any other upstream or third-party component.
