---
name: add-lookup
description: Add a new lookup function (an endpoint under POST /v1/lookup/{name}) to Ravn as a declarative YAML file. Covers choosing IoC types, writing the file, and updating docs/commands.md and the tests. Use when asked to add a lookup function or an indicator type Ravn should recognise.
---

A *lookup function* is one question Ravn can answer about one indicator type, such as `ip`. It
is defined by a YAML file in `lookups/` and served at `POST /v1/lookup/<name>`. Since ADR-0022
Ravn has no in-process sources: the function declares **what** it accepts, and enrichment is
delivered to the call's callback by a bot (docs/bots.md). A loaded lookup function is also an
MCP tool, `lookup_<name>`, with no extra work (ADR-0012).

## Steps

1. Pick the IoC types from `IoCType` in `src/ravn/core/models.py` (architecture.md §4). Check
   `src/ravn/core/ioc.py` recognises and normalises them; extend it there if not.
2. Add `lookups/<name>.yaml`:

   ```yaml
   name: myfunction            # 1-32 chars, lowercase a-z 0-9 - _
   description: "Recognise …"  # shown as-is, max 100 characters, English only
   accepts: [ipv4, ipv6]
   ```

   That is the whole schema (docs/configuration.md#lookup-files). `RAVN_LOOKUPS_DIR` can
   override it at deploy time.
3. Make `POST /v1/tasks` map the type to the function: add the name to `FUNCTION_PREFERENCE` in
   `src/ravn/core/lookups.py` (or rely on the fallback that scans all functions).
4. Update `docs/commands.md` and `README.md`.
5. Tests: loading/override/validation in `tests/core/test_lookups_and_limits.py`, a run through
   the API in `tests/adapters/test_api.py`, and the MCP tool list in `tests/adapters/test_mcp.py`.
6. `uv run ravn --check` must pass, and `uv run pytest`, `ruff` and `mypy` stay green.
