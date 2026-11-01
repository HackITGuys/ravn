"""FR-ACC-01..05: team-level access from teams.yaml."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from ravn.core.access import OPERATOR_TEAM, AccessPolicy, TeamsConfig, load_teams
from ravn.intel.tlp import TLP

REPO = Path(__file__).resolve().parents[2]

CONFIG = {
    "teams": [
        {
            "name": "core",
            "match": {"discord": {"channel_ids": ["222"]}},
            "tasks": ["*"],
            "max_tlp": "amber+strict",
        },
        {
            "name": "community",
            "match": {"discord": {"guild_ids": ["111"]}},
            "tasks": ["ip", "help"],
            "max_tlp": "TLP:GREEN",
        },
        {
            "name": "also-channel",
            "match": {"discord": {"channel_ids": ["222"]}},
            "tasks": ["ip"],
            "max_tlp": "clear",
        },
        {
            "name": "api",
            "match": {"api_token_env": "RAVN_TOKEN_API"},
            "tasks": ["ip"],
            "max_tlp": "green",
        },
    ]
}


@pytest.fixture
def policy(monkeypatch: pytest.MonkeyPatch) -> AccessPolicy:
    monkeypatch.setenv("RAVN_TOKEN_API", "a-long-test-token")
    return AccessPolicy(TeamsConfig.model_validate(CONFIG))


def test_channel_match_beats_guild_match(policy: AccessPolicy) -> None:
    team = policy.resolve_discord(guild_id="111", channel_id="222", parent_channel_id=None)
    assert team is not None and team.name == "core"


def test_ties_go_to_the_first_team(policy: AccessPolicy) -> None:
    team = policy.resolve_discord(guild_id=None, channel_id="222", parent_channel_id=None)
    assert team is not None and team.name == "core"


def test_guild_match(policy: AccessPolicy) -> None:
    team = policy.resolve_discord(guild_id="111", channel_id="999", parent_channel_id=None)
    assert team is not None and team.name == "community"
    assert team.max_tlp is TLP.GREEN


def test_threads_resolve_to_their_parent_channel(policy: AccessPolicy) -> None:
    """FR-ACC-03: a thread under #core is #core, whatever the thread's own ID."""
    team = policy.resolve_discord(guild_id="111", channel_id="thread-1", parent_channel_id="222")
    assert team is not None and team.name == "core"


def test_unmatched_contexts_get_only_help_and_language(policy: AccessPolicy) -> None:
    team = policy.resolve_discord(guild_id="999", channel_id="999", parent_channel_id=None)
    assert team is None
    assert policy.allowed(None, "help") and policy.allowed(None, "language")
    assert not policy.allowed(None, "ip")


def test_team_task_lists(policy: AccessPolicy) -> None:
    community = policy.team("community")
    assert community is not None
    assert policy.allowed(community, "ip") and not policy.allowed(community, "hash")
    core = policy.team("core")
    assert core is not None and policy.allowed(core, "anything")


def test_api_tokens(policy: AccessPolicy) -> None:
    team = policy.resolve_token("a-long-test-token")
    assert team is not None and team.name == "api"
    assert policy.resolve_token("wrong") is None
    assert policy.resolve_token("") is None


def test_operator_team_is_built_in(policy: AccessPolicy) -> None:
    operator = policy.team(OPERATOR_TEAM)
    assert operator is not None and operator.allows("ip") and operator.max_tlp is TLP.RED


@pytest.mark.parametrize(
    "config",
    [
        {"default": {"tasks": ["help", "ip"]}},  # defaults cannot be widened
        {"teams": [{"name": "x", "tasks": ["ip"], "max_tlp": "green"}]},  # no match entry
        {
            "teams": [
                {
                    "name": "x",
                    "match": {"discord": {"guild_ids": ["1"]}},
                    "tasks": [],
                    "max_tlp": "purple",
                }
            ]
        },
        {
            "teams": [
                {
                    "name": OPERATOR_TEAM,
                    "match": {"discord": {"guild_ids": ["1"]}},
                    "tasks": [],
                    "max_tlp": "green",
                }
            ]
        },
        {
            "teams": [
                {
                    "name": "x",
                    "match": {"discord": {"guild_ids": ["1"]}},
                    "tasks": [],
                    "max_tlp": "green",
                    "surprise": True,
                }
            ]
        },
    ],
)
def test_invalid_configs_are_rejected(config: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        TeamsConfig.model_validate(config)


def test_example_file_is_valid() -> None:
    config = load_teams(REPO / "config" / "teams.example.yaml")
    assert [t.name for t in config.teams] == ["cti-core", "community"]


def test_missing_file_means_defaults_only(tmp_path: Path) -> None:
    assert load_teams(tmp_path / "teams.yaml").teams == []
