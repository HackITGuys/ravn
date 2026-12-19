"""Lookup functions from lookups/*.yaml (docs/configuration.md#lookup-files).

A *lookup* is one question Ravn can answer about one indicator type, and it is also one
endpoint: `POST /v1/lookup/{name}`. A *task* is something else: an asynchronous job that runs
many lookups at once (`POST /v1/tasks`, docs/architecture.md §6).

Since ADR-0022 Ravn has no in-process sources: a lookup function declares **what** it accepts,
and the answer's enrichment is delivered to the call's callback by a bot.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from ravn.core.models import IoCType

LOOKUP_NAME_PATTERN = r"^[a-z0-9_-]{1,32}$"
"""Function names are URL path segments, so the set is deliberately small."""

FUNCTION_PREFERENCE = ("ip", "domain", "url", "hash", "vulnerability", "email", "asn", "phone")
"""Which function answers a type when several could. Keeps `POST /v1/tasks` predictable."""


class LookupDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=LOOKUP_NAME_PATTERN)
    description: str = Field(min_length=1, max_length=100)
    accepts: list[IoCType] = Field(min_length=1)
    source: str = Field(default="", exclude=True)
    """File the function came from (for error messages)."""


class LookupFileError(ValueError):
    pass


class LookupSet:
    """The loaded functions by name. A later directory overrides a function of the same name."""

    def __init__(self, lookups: dict[str, LookupDef]) -> None:
        self.lookups = lookups

    def get(self, name: str) -> LookupDef | None:
        return self.lookups.get(name)

    def function_for(self, ioc_type: IoCType) -> LookupDef | None:
        """The lookup function that answers this indicator type, if any is loaded."""
        for name in FUNCTION_PREFERENCE:
            definition = self.lookups.get(name)
            if definition is not None and ioc_type in definition.accepts:
                return definition
        for definition in self.lookups.values():
            if ioc_type in definition.accepts:
                return definition
        return None

    def __iter__(self) -> Iterator[LookupDef]:
        yield from self.lookups.values()

    def __len__(self) -> int:
        return len(self.lookups)


def load_lookups(directories: Iterable[Path]) -> LookupSet:
    """Load function files; a later directory overrides functions of the same name."""
    loaded: dict[str, LookupDef] = {}
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                if not isinstance(data, dict):
                    raise ValueError("the file must be a mapping")
                definition = LookupDef.model_validate({**data, "source": path.name})
            except (yaml.YAMLError, ValueError) as exc:
                raise LookupFileError(f"{path}: {exc}") from exc
            loaded[definition.name] = definition
    return LookupSet(loaded)


def validate_lookups(functions: LookupSet) -> list[str]:
    """Problems with the loaded functions, as readable messages (empty list = all good)."""
    return []  # the schema already enforces name, description and accepts; override is by design
