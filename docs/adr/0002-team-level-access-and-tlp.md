# ADR-0002: Team-level access control and TLP enforcement

- **Status:** Superseded by [ADR-0006](0006-open-access.md)
- **Date:** 2026-10-31

## Context

Some tasks use paid quotas, some send data to third parties, and some return sensitive data (internal inventories, personal data, partner intel). Ravn needs a way to restrict them. A full per-user role model (identity provider integration, role mapping, an audit trail) is a lot of work for v1, and it varies a lot between chat platforms. The CTI community already labels sensitive information with the Traffic Light Protocol (TLP).

## Decision

1. **Access is granted to teams, not users.** `teams.yaml` maps platform contexts (Discord server or channel IDs, REST/MCP tokens) to a set of tasks. Everyone in a matching context gets that team's tools.
   - The most specific match wins (channel before guild).
   - Threads resolve to their parent channel.
   - Unmatched contexts and DMs get only `help` and `language`.
2. **Every result carries a TLP 2.0 label.** It comes from the source's default (overridable) or from the markings on imported data.
3. **Each team has a `max_tlp` ceiling.** Findings above it are withheld with a visible note, or sent ephemerally to the requester if the team opts in.
4. **Queries carry a TLP too.** A query at AMBER or higher never reaches submit tasks or sources that publish what they are asked.
5. **TLP is enforced in exactly one function** in the engine, which also feeds exports.

## Consequences

- Simple to configure and to reason about: "this channel is the SOC channel and can do X".
- Anyone who can post in a team's channel can use all of that team's tools. Channel membership on the platform therefore *is* the access control, and admins must manage it accordingly.
- No per-user audit trail yet. Command invocations are logged at NOTICE with the user ID as a stopgap.
- Per-user roles and an audit log stay on the TODO list. They can be added on top of this model later, by narrowing a team's tools per role, without changing the TLP design.
