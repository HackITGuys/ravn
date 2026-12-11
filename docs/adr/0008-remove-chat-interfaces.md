# ADR-0008: Remove the chat interfaces, the CLI, MCP and i18n; prune providers

- **Status:** Accepted
- **Date:** 2026-12-11
- **Amends:** [ADR-0007](0007-api-first-scope.md) (the pause it describes becomes a removal)
- **Does not change:** [ADR-0006](0006-open-access.md) (access and TLP rules), [ADR-0004](0004-stix-taxii-misp-intel-store.md) and [ADR-0005](0005-misp-over-rest.md) (the intel store and MISP stay)

## Context

[ADR-0007](0007-api-first-scope.md) made the FastAPI service the product and paused the chat interfaces: the Discord bot, the CLI and the planned MCP server. The pause left the code in the tree, tested but unexercised.

Ravn now has one job: answer a search for what a set of intel tools knows about an indicator. Everything that exists to present that answer in a chat window or a terminal is dead weight — it is maintained, tested and reviewed without ever being used, and it drags a translation layer, a per-user preferences table, a caller-context model and three runtime dependencies behind it. Paused code that nobody runs is a liability, not an option.

The provider set inherited from v0.1 also carried sources that are not on the agreed list. They earn their keep in a bot that tries to be comprehensive; in an API that must be predictable about which tools it asks, they add cost, latency and surface area.

## Decision

1. **The Discord adapter, the CLI and the text renderers are deleted.** So are the gettext catalogs, the `translator` helper and the localisation requirements they served.
2. **The only entrypoint is the server.** `ravn` (or `python -m ravn`) serves the API, the feed poller and housekeeping. `ravn --check` validates the environment, the task files and `feeds.yaml`, and exits; that is what CI runs.
3. **The request model loses its caller context.** `Request` carries the task and the query TLP, nothing else: no platform, no guild or channel, no user ID, no locale. The stored result keeps the task and the label because they describe the answer, not the asker.
4. **The result model loses its translation hints.** `Fact.translate_value` goes, and `flag()` returns plain `yes`/`no`. Nothing rewrites a source's data, and nothing translates Ravn's own strings.
5. **MCP is removed as a name.** It was never implemented: it existed as a settings flag and a warning line. Neither remains.
6. **Providers are pruned to the agreed list.** GreyNoise, RDAP, crt.sh, CIRCL hashlookup and the Tor/cloud-range datasets are deleted, along with the tasks that named them. Kept: VirusTotal, AbuseIPDB, Criminal IP (settings), IPinfo, Shodan, urlscan.io, abuse.ch (all four platforms), AlienVault OTX, NVD, VulnCheck, EPSS, CISA KEV, MISP, the local intel store and MITRE ATT&CK.
7. **The intel store, STIX/TAXII/MISP and `feeds.yaml` stay.** They are how a lookup answers from what the team already knows, and how ATT&CK reaches the `attack` task.
8. **The stored-results schema is replaced, not migrated.** Results live for `RAVN_RESULT_RETENTION` (24 h), so `results` and `user_prefs` are dropped and recreated on startup when an older database is found.

## Consequences

- **Three dependencies fewer:** `discord.py`, `click` and `babel` leave the image, along with the `ravn` command's subcommands (`run`, `lookup`, `feeds sync`, `check-config`, `i18n …`).
- **`RAVN_DISCORD_*`, `RAVN_MCP_ENABLED`, `RAVN_DEFAULT_LOCALE`, `RAVN_JOB_MAX_WAIT_SECONDS` and `RAVN_GREYNOISE_API_KEY` are gone.** An old deployment still setting them starts cleanly: unknown `RAVN_*` variables are ignored. `RAVN_DISCORD_TOKEN` in a compose file silently does nothing.
- **`ravn run` becomes `ravn`.** The Dockerfile's `CMD ["run"]` goes with it; the image entrypoint is the bare command.
- **The Discord bot can be recovered from git history** (`git show 87cdb42`), and re-adding an adapter is a new ADR, not a revert of this one.
- **Fewer sources per task.** An IP lookup no longer gets a registry record or a Tor/cloud answer from Ravn itself; a domain lookup no longer gets certificate transparency. Those answers were cheap, and their removal is a real loss in coverage — it is accepted in exchange for a smaller, clearer provider set.
- **The API and its schema do not change shape for callers** beyond `request` losing its caller fields. Endpoints, error codes, verdicts and TLP behaviour are as they were.
- **Requirements:** FR-IF-01, FR-IF-02, FR-IF-04, FR-IF-05, FR-OUT-01 to FR-OUT-05 and FR-I18N-01 to FR-I18N-07 are withdrawn. FR-ACC-06 and FR-OUT-06 are rewritten for an API with no caller context, and NFR-OPS-06 changes from `ravn check-config` to `ravn --check`. FR-ENG-07 (long-running jobs) is rewritten: without a chat deadline there is no acknowledgement step, so a request holds until its result is ready.
