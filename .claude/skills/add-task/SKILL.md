---
name: add-task
description: Add a new enrichment task (an endpoint under POST /v1/tasks) to Ravn as a declarative YAML file. Covers choosing IoC types, providers, verdict strategy, lookup vs submit and TLP behaviour, then updating docs/commands.md and the tests. Use when asked to add a task, lookup or enrichment workflow that combines existing providers.
---

# Add a task to Ravn

A *task* is one enrichment question, such as `ip`. It is defined by a YAML file in `tasks/` and is served at `POST /v1/tasks/<name>`. It needs **no Python** as long as its providers already exist. The schema is in `docs/configuration.md#task-files`, and the engine flow is in `docs/architecture.md` §6.

This procedure is written so that a human can follow it without AI help.

**If a provider you need does not exist yet,** follow the **add-provider** skill for it first.

## 1. Design the task

Answer these questions before writing the file:

| Question | Notes |
|---|---|
| Name | 1–32 characters, lowercase, `a-z0-9-_`; becomes `/v1/tasks/<name>`. Must not clash with existing tasks (`ls tasks/`) |
| Kind | `lookup` (read-only) or `submit` (sends data: scans, uploads, reports, adds). A submit task is refused for queries at TLP AMBER or higher, so make sure that is acceptable |
| Accepts | IoC types from `docs/architecture.md` §4 |
| Providers | Which sources, in display order. Start with `local_intel` for lookup tasks. Mark phase-2 or paid sources `optional: true`. A lookup task must not list a submit-only provider |
| Verdict | `worst` (default; the most severe verdict wins), or `weighted` with a weight per provider |
| Timeout | Default 15 s. Long-running submit tasks rely on the job mechanism (FR-ENG-07) |

## 2. Write the task file

1. Copy [task_template.yaml](task_template.yaml) to `tasks/<name>.yaml` and fill it in.
2. Write `description` in plain English. It is what `GET /v1/tasks` returns for the task. Keep it to 100 characters or fewer.

## 3. Access

Nothing to configure: every task is available to everyone who can use Ravn ([ADR-0006](../../../docs/adr/0006-open-access.md)). If the task uses a paid quota, submits data or returns personal data, say so in its row in `docs/commands.md`, so analysts know before they run it.

## 4. Documentation

- Add a row to the catalogue in `docs/commands.md`: Task | Accepts | Sources | Kind. Mark sources that are wanted but not built with ².
- If the task is new scope rather than a new combination of existing sources, add it to `docs/project-description.md` §4 and to the README task table.
- If the task introduces new behaviour (not only a new combination of providers), add a requirement to `docs/requirements.md` with the next free ID.

## 5. Strings

- The `description` and every label are plain English; there is no translation layer (ADR-0008).

## 6. Tests

Add `tests/tasks/test_<name>.py`, or extend the task-loading tests, covering:

- `ravn --check` accepts the file (the schema is valid, every provider exists, and a lookup task has no submit-only provider)
- inputs of the wrong IoC type are rejected with the message `IoCError` carries
- with all providers mocked, the engine returns one finding per provider and the expected aggregated verdict
- **for submit tasks:** a query at `tlp:amber` is refused (FR-TLP-04)

## 7. Quality gates

```sh
uv run ravn --check
uv run pytest -q
uv run ruff check . && uv run mypy
```

## Done when

- [ ] `tasks/<name>.yaml` validates.
- [ ] `docs/commands.md` and, if the task is new scope, the README and project description are updated.
- [ ] Tests, ruff and mypy pass.
