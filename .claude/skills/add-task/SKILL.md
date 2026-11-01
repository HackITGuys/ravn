---
name: add-task
description: Add a new enrichment task (a /ravn subcommand, REST endpoint, MCP tool and CLI lookup) to Ravn as a declarative YAML file. Covers choosing IoC types, providers, verdict strategy, lookup vs submit and TLP behaviour, then updating teams.example.yaml, docs/commands.md, the English strings and the tests. Use when asked to add a new command, task, lookup or enrichment workflow that combines existing providers.
---

# Add a task to Ravn

A *task* is one command, such as `/ravn ip`. It is defined by a YAML file in `tasks/` and needs **no Python** as long as its providers already exist. The schema is in `docs/configuration.md#task-files`, and the engine flow is in `docs/architecture.md` §6.

This procedure is written so that a human can follow it without AI help.

**If a provider you need does not exist yet,** follow the **add-provider** skill for it first.

## 1. Design the task

Answer these questions before writing the file:

| Question | Notes |
|---|---|
| Name | 1–32 characters, lowercase, `a-z0-9-_`; becomes `/ravn <name>`. Must not clash with existing tasks (`ls tasks/`) |
| Kind | `lookup` (read-only) or `submit` (sends data: scans, uploads, reports, adds). A submit task is refused for queries at TLP AMBER or higher, so make sure that is acceptable |
| Accepts | IoC types from `docs/architecture.md` §4 |
| Providers | Which sources, in display order. Start with `local_intel` for lookup tasks. Mark phase-2 or paid sources `optional: true`. A lookup task must not list a submit-only provider |
| Verdict | `worst` (default; the most severe verdict wins), or `weighted` with a weight per provider |
| Timeout | Default 15 s. Long-running submit tasks rely on the job mechanism (FR-ENG-07) |
| Who may use it | Which teams in `teams.yaml`? Tasks that are paid, submit data or return personal data should not go to broad community teams |

**Discord's limit is 25 subcommands under `/ravn`.** Count the existing tasks first. If the new task would exceed the limit, stop and raise it, because grouping commands needs a design decision (a new ADR).

## 2. Write the task file

1. Copy [task_template.yaml](task_template.yaml) to `tasks/<name>.yaml` and fill it in.
2. Write `description` in English. It is the gettext msgid and is shown in Discord, the API and MCP. Keep it to 100 characters or fewer (Discord's limit).

## 3. Access

Add the task to the right `tasks:` lists in `config/teams.example.yaml`, and add it to `docs/configuration.md` if the examples there list tasks.

## 4. Documentation

- Add a row to the catalogue in `docs/commands.md`: Task | Usage | Accepts | Sources | Kind | Phase. Mark phase-2 sources with ².
- If the task is user-visible in v1, add it to the README command summary.
- If the task introduces new behaviour (not only a new combination of providers), add a requirement to `docs/requirements.md` with the next free ID.

## 5. Strings

- Run `uv run ravn i18n extract` so the new description and any new command strings land in `messages.pot`.
- Leave `nb` and `es` to the `translator` agent. They fall back to English.

## 6. Tests

Add `tests/tasks/test_<name>.py`, or extend the task-loading tests, covering:

- `ravn check-config` accepts the file (the schema is valid, every provider exists, and a lookup task has no submit-only provider)
- inputs of the wrong IoC type are rejected with the localised message
- with all providers mocked, the engine returns one finding per provider and the expected aggregated verdict
- **for submit tasks:** a query at `tlp:amber` is refused (FR-TLP-04)

## 7. Quality gates

```sh
uv run ravn check-config
uv run pytest -q
```

## Done when

- [ ] `tasks/<name>.yaml` validates, and the task count is still 25 or fewer.
- [ ] `teams.example.yaml`, `docs/commands.md` and the README (if v1) are updated.
- [ ] Strings are extracted.
- [ ] Tests pass.
