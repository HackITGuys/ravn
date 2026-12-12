"""Lookup functions from lookups/*.yaml (docs/configuration.md#lookup-files).

A *lookup* is one question Ravn can answer about one indicator type, and it is also one
endpoint: `POST /v1/lookup/{name}`. A *scan* is a lookup that may go on to submit the
indicator to a source, and it is `POST /v1/scan/{name}`; it runs its lookup function first
and only then decides whether a scan is still needed.

A *task* is something else: an asynchronous job that runs many lookups at once
(`POST /v1/tasks`, docs/architecture.md §6).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from ravn.core.models import IoCType

LOOKUP_NAME_PATTERN = r"^[a-z0-9_-]{1,32}$"
"""Function names are URL path segments, so the set is deliberately small."""

LookupKind = Literal["lookup", "scan"]

FUNCTION_PREFERENCE = ("ip", "domain", "url", "hash", "vulnerability")
"""Which function answers a type when several could. Keeps `POST /v1/tasks` predictable."""


class VerdictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    strategy: Literal["worst", "weighted"] = "worst"
    weights: dict[str, float] = {}


class ProviderRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    params: dict[str, Any] = {}
    optional: bool = False


class LookupDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=LOOKUP_NAME_PATTERN)
    kind: LookupKind = "lookup"
    description: str = Field(min_length=1, max_length=100)
    accepts: list[IoCType] = Field(min_length=1)
    timeout_seconds: float | None = Field(default=None, gt=0)
    verdict: VerdictConfig = VerdictConfig()
    providers: list[ProviderRef] = []
    """The lookup pass. A scan leaves this empty and inherits its lookup function's sources."""
    submit: list[ProviderRef] = []
    """Scan functions only: the sources that may actively ask for a new scan."""
    source: str = Field(default="", exclude=True)
    """File the function came from (for error messages)."""


class LookupFileError(ValueError):
    pass


@dataclass(frozen=True)
class LookupSet:
    """The loaded functions, addressed by kind and name.

    Both kinds share a namespace of names on purpose: `url` is `POST /v1/lookup/url` and
    `POST /v1/scan/url`, and the scan of a name always starts from that name's lookup.
    """

    lookups: dict[str, LookupDef]
    scans: dict[str, LookupDef]

    def get(self, kind: LookupKind, name: str) -> LookupDef | None:
        return (self.scans if kind == "scan" else self.lookups).get(name)

    def function_for(self, ioc_type: IoCType) -> LookupDef | None:
        """The lookup function that answers this indicator type, if any is loaded."""
        for name in FUNCTION_PREFERENCE:
            definition = self.lookups.get(name)
            if definition is not None and ioc_type in definition.accepts:
                return definition
        return None

    def scan_for(self, ioc_type: IoCType) -> LookupDef | None:
        """A scan function whose lookup pass answers this indicator type, if any."""
        for definition in self.scans.values():
            base = self.lookups.get(definition.name)
            if base is not None and ioc_type in base.accepts:
                return definition
        return None

    def __iter__(self) -> Iterator[LookupDef]:
        yield from self.lookups.values()
        yield from self.scans.values()

    def __len__(self) -> int:
        return len(self.lookups) + len(self.scans)


def load_lookups(directories: Iterable[Path]) -> LookupSet:
    """Load function files; a later directory overrides functions of the same kind and name."""
    loaded: dict[tuple[LookupKind, str], LookupDef] = {}
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                definition = LookupDef.model_validate({**data, "source": path.name})
            except (yaml.YAMLError, ValueError) as exc:
                raise LookupFileError(f"{path}: {exc}") from exc
            loaded[(definition.kind, definition.name)] = definition
    return LookupSet(
        lookups={n: d for (k, n), d in loaded.items() if k == "lookup"},
        scans={n: d for (k, n), d in loaded.items() if k == "scan"},
    )


class ProviderInfo(BaseModel):
    """What lookup validation needs to know about a provider class."""

    ioc_types: frozenset[IoCType]
    supports_lookup: bool
    supports_submit: bool


def validate_lookups(functions: LookupSet, providers: Mapping[str, ProviderInfo]) -> list[str]:
    """Problems with the loaded functions, as readable messages (empty list = all good)."""
    problems: list[str] = []
    for definition in functions:
        where = f"{definition.kind} {definition.name!r} ({definition.source})"
        problems.extend(_ref_problems(definition, definition.providers, providers, "lookup", where))
        problems.extend(_ref_problems(definition, definition.submit, providers, "submit", where))
        unknown_weights = set(definition.verdict.weights) - {
            ref.name for ref in (*definition.providers, *definition.submit)
        }
        if unknown_weights:
            problems.append(
                f"{where}: weights for providers not in the function: {unknown_weights}"
            )
        if definition.kind == "scan":
            if definition.providers:
                problems.append(f"{where}: a scan inherits the providers of its lookup function")
            if not definition.submit:
                problems.append(f"{where}: a scan needs at least one provider that can submit")
            base = functions.lookups.get(definition.name)
            if base is None:
                problems.append(
                    f"{where}: a scan must share its name with a lookup function, and there is "
                    f"no lookup {definition.name!r} to run first"
                )
            elif set(base.accepts) != set(definition.accepts):
                problems.append(f"{where}: accepts must match lookup {definition.name!r}")
        else:
            if not definition.providers:
                problems.append(f"{where}: a lookup needs at least one provider")
            if definition.submit:
                problems.append(f"{where}: only a scan function may have a submit list")
    return problems


def _ref_problems(
    definition: LookupDef,
    refs: Iterable[ProviderRef],
    providers: Mapping[str, ProviderInfo],
    mode: Literal["lookup", "submit"],
    where: str,
) -> list[str]:
    problems: list[str] = []
    for ref in refs:
        info = providers.get(ref.name)
        if info is None:
            problems.append(f"{where}: unknown provider {ref.name!r}")
            continue
        if mode == "lookup" and not info.supports_lookup:
            problems.append(f"{where}: {ref.name!r} cannot look up; use it in submit")
        if mode == "submit" and not info.supports_submit:
            problems.append(f"{where}: {ref.name!r} does not support submit")
        if not info.ioc_types & set(definition.accepts):
            problems.append(f"{where}: {ref.name!r} supports none of {definition.accepts}")
    return problems
