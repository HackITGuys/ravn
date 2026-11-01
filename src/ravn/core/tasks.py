"""Task definitions from tasks/*.yaml (docs/configuration.md#task-files)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from ravn.core.models import IoCType

TASK_NAME_PATTERN = r"^[a-z0-9_-]{1,32}$"
MAX_SUBCOMMANDS = 25
"""Discord's limit for subcommands in one group."""

SYSTEM_COMMANDS = ("extract", "export", "import", "feeds", "language", "status", "help")
"""Commands implemented in code rather than as task files."""


class VerdictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    strategy: Literal["worst", "weighted"] = "worst"
    weights: dict[str, float] = {}


class ProviderRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    params: dict[str, Any] = {}
    optional: bool = False


class TaskDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=TASK_NAME_PATTERN)
    kind: Literal["lookup", "submit"]
    description: str = Field(min_length=1, max_length=100)
    accepts: list[IoCType] = Field(min_length=1)
    timeout_seconds: float | None = Field(default=None, gt=0)
    verdict: VerdictConfig = VerdictConfig()
    providers: list[ProviderRef] = Field(min_length=1)
    source: str = Field(default="", exclude=True)
    """File the task came from (for error messages)."""


class TaskFileError(ValueError):
    pass


def load_tasks(directories: Iterable[Path]) -> dict[str, TaskDef]:
    """Load task files; a later directory overrides tasks of the same name."""
    tasks: dict[str, TaskDef] = {}
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                task = TaskDef.model_validate({**data, "source": path.name})
            except (yaml.YAMLError, ValueError) as exc:
                raise TaskFileError(f"{path}: {exc}") from exc
            if task.name in SYSTEM_COMMANDS:
                raise TaskFileError(f"{path}: {task.name!r} is a built-in command name")
            tasks[task.name] = task
    return tasks


class ProviderInfo(BaseModel):
    """What task validation needs to know about a provider class."""

    ioc_types: frozenset[IoCType]
    supports_lookup: bool
    supports_submit: bool


def validate_tasks(
    tasks: Mapping[str, TaskDef], providers: Mapping[str, ProviderInfo]
) -> list[str]:
    """Problems with the loaded tasks, as readable messages (empty list = all good)."""
    problems: list[str] = []
    for task in tasks.values():
        where = f"task {task.name!r} ({task.source})"
        for ref in task.providers:
            info = providers.get(ref.name)
            if info is None:
                problems.append(f"{where}: unknown provider {ref.name!r}")
                continue
            if task.kind == "lookup" and not info.supports_lookup:
                problems.append(f"{where}: {ref.name!r} is submit-only; use it in a submit task")
            if task.kind == "submit" and not info.supports_submit:
                problems.append(f"{where}: {ref.name!r} does not support submit")
            if not info.ioc_types & set(task.accepts):
                problems.append(f"{where}: {ref.name!r} supports none of {task.accepts}")
        unknown_weights = set(task.verdict.weights) - {ref.name for ref in task.providers}
        if unknown_weights:
            problems.append(f"{where}: weights for providers not in the task: {unknown_weights}")
    total = len(tasks) + len(SYSTEM_COMMANDS)
    if total > MAX_SUBCOMMANDS:
        problems.append(
            f"{total} commands under /ravn; Discord allows {MAX_SUBCOMMANDS} (needs an ADR)"
        )
    return problems
