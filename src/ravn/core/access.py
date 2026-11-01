"""Team-level access control from teams.yaml (ADR-0002, docs/architecture.md §7)."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ravn.intel.tlp import TLP, TLPValue
from ravn.logging import get_logger
from ravn.util import read_secret

log = get_logger(__name__)

DEFAULT_TASKS = ("help", "language")
"""What DMs and unmatched channels may run. Fixed in v1 (FR-ACC-04)."""

OPERATOR_TEAM = "operator"
"""Pseudo-team for the CLI, which runs inside the container (docs/architecture.md §7)."""


class DiscordMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    guild_ids: list[str] = []
    channel_ids: list[str] = []

    @field_validator("guild_ids", "channel_ids", mode="before")
    @classmethod
    def _as_strings(cls, value: object) -> object:
        return [str(v) for v in value] if isinstance(value, list) else value


class TeamMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discord: DiscordMatch = DiscordMatch()
    api_token_env: str | None = None


class Team(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    match: TeamMatch = TeamMatch()
    tasks: list[str]
    max_tlp: TLPValue
    ephemeral_above_ceiling: bool = False
    default_query_tlp: TLPValue | None = None

    @model_validator(mode="after")
    def _has_match(self) -> Self:
        m = self.match
        if not (m.discord.guild_ids or m.discord.channel_ids or m.api_token_env):
            raise ValueError(f"team {self.name!r} needs at least one match entry")
        return self

    def allows(self, task: str) -> bool:
        return "*" in self.tasks or task in self.tasks


class DefaultAccess(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tasks: list[str] = list(DEFAULT_TASKS)

    @field_validator("tasks")
    @classmethod
    def _not_wider(cls, value: list[str]) -> list[str]:
        extra = set(value) - set(DEFAULT_TASKS)
        if extra:
            raise ValueError(f"default tasks are fixed to {DEFAULT_TASKS}; remove {sorted(extra)}")
        return value


class TeamsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default: DefaultAccess = DefaultAccess()
    teams: list[Team] = []

    @model_validator(mode="after")
    def _unique(self) -> Self:
        names = [team.name for team in self.teams]
        duplicates = {name for name in names if names.count(name) > 1}
        if duplicates or OPERATOR_TEAM in names:
            raise ValueError(f"team names must be unique and not {OPERATOR_TEAM!r}: {duplicates}")
        return self


def load_teams(path: Path) -> TeamsConfig:
    if not path.is_file():
        log.warning("no teams file at %s: only help and language are available", path)
        return TeamsConfig()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return TeamsConfig.model_validate(data)


class AccessPolicy:
    """Resolves the team for a request and decides which tasks it may run."""

    def __init__(self, config: TeamsConfig) -> None:
        self.config = config
        self._by_name = {team.name: team for team in config.teams}
        # Built without validation: the operator team has no match entries on purpose.
        self._by_name[OPERATOR_TEAM] = Team.model_construct(
            name=OPERATOR_TEAM,
            match=TeamMatch(),
            tasks=["*"],
            max_tlp=TLP.RED,
            ephemeral_above_ceiling=False,
            default_query_tlp=None,
        )
        self._tokens: list[tuple[str, Team]] = []
        for team in config.teams:
            if team.match.api_token_env:
                token = read_secret(team.match.api_token_env)
                if token:
                    self._tokens.append((token, team))
                else:
                    log.warning("team %s: %s is not set", team.name, team.match.api_token_env)

    def team(self, name: str | None) -> Team | None:
        return self._by_name.get(name) if name else None

    def resolve_discord(
        self, *, guild_id: str | None, channel_id: str | None, parent_channel_id: str | None
    ) -> Team | None:
        """Most specific match wins: channel before guild; ties → first team (FR-ACC-02/03)."""
        channel = parent_channel_id or channel_id
        if channel:
            for team in self.config.teams:
                if channel in team.match.discord.channel_ids:
                    return team
        if guild_id:
            for team in self.config.teams:
                if guild_id in team.match.discord.guild_ids:
                    return team
        return None

    def resolve_token(self, token: str) -> Team | None:
        found: Team | None = None
        for expected, team in self._tokens:  # compare every token: constant time per token
            if hmac.compare_digest(expected.encode(), token.encode()) and found is None:
                found = team
        return found

    def allowed(self, team: Team | None, task: str) -> bool:
        if team is None:
            return task in self.config.default.tasks
        return team.allows(task)

    def secret_values(self) -> list[str]:
        return [token for token, _ in self._tokens]
