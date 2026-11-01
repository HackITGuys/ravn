# ADR-0006: Open access: no team restrictions and no TLP ceiling

- **Status:** Accepted
- **Date:** 2026-11-01
- **Supersedes:** [ADR-0002](0002-team-level-access-and-tlp.md)

## Context

[ADR-0002](0002-team-level-access-and-tlp.md) gave Ravn team-level access control. `teams.yaml` decided which tasks each Discord server or channel could use, and each team had a TLP ceiling (`max_tlp`) that withheld findings above it.

Ravn is a tool for HackITGuys' threat-intelligence team. The analysts must see everything Ravn knows, including TLP:RED intelligence they have received themselves from MISP, TAXII partners or imported files. A ceiling that hides TLP:RED from the people it was shared with gets in the way of their work. Per-team task lists add configuration and code without any benefit when everyone who uses the bot is on the same team.

## Decision

1. **Ravn has no access control of its own.** Everyone who can use the bot can run every task: in any channel, in threads and in DMs. There is no `teams.yaml` and there are no per-user or per-channel restrictions.
2. **There is no TLP output ceiling.** Every finding is shown in full, whatever its TLP. Nothing is withheld, and nothing is sent privately because of its TLP.
3. **TLP labels stay.**
   - Every finding still carries a TLP.
   - Each result shows the most restrictive TLP among its findings with data.
   - Exports keep their TLP markings.

   The label tells the reader how far they may share what they see.
4. **The query TLP stays.** It is operational security (OPSEC), not access control. A question labelled AMBER or higher is never sent to sources that publish what they are asked, and never reaches submit tasks. The default comes from `RAVN_DEFAULT_QUERY_TLP`.
5. **The boundary is who can reach the bot:**
   - **Discord:** whoever can use the app's commands. This is controlled in Discord, not in Ravn:
     - make the application private (turn off "Public Bot"), so that only its owners can add it to a server
     - install it only in servers where everyone may see everything
     - or restrict which roles and channels may use its commands, under Server Settings → Integrations
   - **REST API:** one bearer token, `RAVN_API_TOKEN`. Without it, the API refuses every `/v1` call.
   - **CLI:** whoever can run commands inside the container.

## Consequences

- **Less configuration and code.** `teams.yaml`, the access module and the TLP filtering are gone.
- **Everyone in a channel where Ravn answers sees TLP:RED results.** Discord server membership and Discord's integration permissions are the only control. Do not install Ravn in a server that has community members or partners, unless its commands are restricted there.
- **TLP:RED shown in Discord is stored on Discord's servers,** like any other message. The team decides whether that is acceptable for the intelligence it handles.
- **Results are not scoped.** Anyone who can use Ravn can open any stored result by its ID (export and the result buttons).
- **Imported files** go into one intel-store feed, `import`.
- **Requirements:** FR-ACC-01 to FR-ACC-05, FR-ACC-07, FR-TLP-03 and FR-TLP-07 are withdrawn, and FR-ACC-08 is added. "Per-user roles" is removed from the TODO list.
- **If restrictions are needed again,** for example when community members join the server, they need a new ADR. Discord's integration permissions are the first thing to try, because they need no code.
