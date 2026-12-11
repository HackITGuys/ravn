# Architecture decision records

Each significant decision gets a short record covering its context, the decision and its consequences. Never rewrite an accepted ADR. If a decision changes, add a new ADR that supersedes it and set the old one's status to `Superseded by ADR-NNNN`.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-ports-and-adapters.md) | Ports and adapters, one engine for every interface | Accepted |
| [0002](0002-team-level-access-and-tlp.md) | Team-level access control and TLP enforcement | Superseded by 0006 |
| [0003](0003-sdk-policy.md) | SDK policy for sources and platforms | Accepted |
| [0004](0004-stix-taxii-misp-intel-store.md) | STIX, TAXII and MISP support with a local intel store | Accepted, amended by 0005 and 0006 |
| [0005](0005-misp-over-rest.md) | MISP over its REST API; MISP↔STIX conversion deferred | Accepted |
| [0006](0006-open-access.md) | Open access: no team restrictions and no TLP ceiling | Accepted |
| [0007](0007-api-first-scope.md) | The API is the product; other interfaces are paused | Accepted, amended by 0008 |
| [0008](0008-remove-chat-interfaces.md) | Remove the chat interfaces, the CLI, MCP and i18n; prune providers | Accepted |

Template for new ADRs:

```markdown
# ADR-NNNN: <title>

- **Status:** Proposed | Accepted | Superseded by ADR-NNNN
- **Date:** YYYY-MM-DD

## Context
## Decision
## Consequences
```
