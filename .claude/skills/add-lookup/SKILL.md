---
name: add-lookup
description: Add a new lookup function (an endpoint under POST /v1/lookup/{name}) to Ravn as a declarative YAML file, plus the scan that shares its name when the function may submit. Covers choosing IoC types, providers, verdict strategy, lookup versus scan and TLP behaviour, then updating docs/commands.md and the tests. Use when asked to add a lookup function, a scan, or an enrichment workflow that combines existing providers.
---

# Add a lookup function to Ravn

A *lookup function* is one enrichment question, such as `ip`. It is defined by a YAML file in `lookups/` and served at `POST /v1/lookup/<name>`. It needs **no Python** as long as its providers already exist. The file schema is in `docs/configuration.md#lookup-files`, and the engine flow is in `docs/architecture.md` §6. A loaded lookup function is also an MCP tool, `lookup_<name>`, with no extra work (`docs/architecture.md` §15, ADR-0012).

A *scan* is a second file with `kind: scan` and the same `name` as a lookup. It runs that lookup's sources first and only then submits the indicator to a source that supports submit. It is served at `POST /v1/scan/<name>`.

A *task* is not a definition. It is the asynchronous job `POST /v1/tasks` starts over a block of text. Do not call a function a task.

This procedure is written so that a human can follow it without AI help.

**If a provider you need does not exist yet,** follow the **add-provider** skill for it first.

## 1. Design the function

Answer these questions before writing the file:

| Question | Notes |
|---|---|
| Name | 1–32 characters, lowercase, `a-z0-9-_`; becomes `/v1/lookup/<name>`. Must not clash with a loaded function (`ls lookups/`) |
| Kind | `lookup` (reads only) or `scan` (may submit: a new scan, an upload, a report). A scan is refused for queries at TLP AMBER or higher, so make sure that is acceptable |
| Accepts | IoC types from `docs/architecture.md` §4. A scan's `accepts` must match the lookup it extends |
| Providers | Which sources, in display order. Start with `local_intel`. Mark phase-2 or paid sources `optional: true`. A lookup must not list a submit-only provider |
| Submit | Scan only: the sources that may be asked for a new scan. Each needs `supports_submit`. A scan keeps `providers` empty and inherits the lookup's sources, so there is one place to change them |
| Verdict | `worst` (default; the most severe verdict wins), or `weighted` with a weight per provider |
| Timeout | `timeout_seconds` overrides `RAVN_LOOKUP_TIMEOUT_SECONDS` (15 s) for the whole pass. A slow source, such as a c99 subdomain scan, needs more |

## 2. Write the file

1. Start from a file that is close to what you want, such as [lookups/ip.yaml](../../../lookups/ip.yaml). Every key is in `docs/configuration.md#lookup-files`.
2. Write `description` in plain English. It is what `GET /v1/lookups` returns for the function. Keep it to 100 characters or fewer.
3. For a scan, set `kind: scan`, keep the lookup's `name` and `accepts`, drop `providers`, and list `submit` instead. `lookups/scan-url.yaml` is the shipped example.

## 3. Access

Nothing to configure: every function is available to everyone who can use Ravn ([ADR-0006](../../../docs/adr/0006-open-access.md)). If the function uses a paid quota, and for every scan, say so in its row in `docs/commands.md`, so analysts know before they run it.

## 4. Documentation

- Add a row to the catalogue in `docs/commands.md`: Function | Accepts | Sources | Kind. Mark sources that are wanted but not built with ². The MCP tool list follows the file, so nothing else needs adding there.
- If the function is new scope rather than a new combination of existing sources, add it to `docs/project-description.md` §6 and to the function table in the README.
- If it introduces new behaviour (not only a new combination of providers), add a requirement to `docs/requirements.md` with the next free ID.

## 5. Strings

- The `description` and every label are plain English; there is no translation layer (ADR-0008).

## 6. Tests

Add cases to `tests/core/test_lookups_and_limits.py` (file loading and validation) and, for an endpoint, to `tests/adapters/test_api.py`, covering:

- `ravn --check` accepts the file: the schema is valid and every provider exists
- a lookup that names a submit-only provider is rejected, and so is a scan without a matching lookup or with its own `providers`
- inputs of the wrong IoC type are rejected with the message `IoCError` carries
- with all providers mocked, the engine returns one finding per provider and the expected aggregated verdict
- **for a scan:** a query at `tlp:amber` is refused (FR-TLP-08), and no source is asked for a new scan when one of them already had a report

## 7. Quality gates

```sh
uv run ravn --check
uv run pytest -q
uv run ruff check . && uv run mypy
```

## Done when

- [ ] `lookups/<name>.yaml` validates.
- [ ] A scan shares its name with a lookup, keeps `providers` empty and lists only submit-capable providers.
- [ ] `docs/commands.md` and, if the function is new scope, the README and the project description are updated.
- [ ] Tests, ruff and mypy pass.
