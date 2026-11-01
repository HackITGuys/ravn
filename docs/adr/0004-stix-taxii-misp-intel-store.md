# ADR-0004: STIX, TAXII and MISP support with a local intel store

- **Status:** Accepted; the MISP client choice is amended by [ADR-0005](0005-misp-over-rest.md), and the "team ceiling" consequence is superseded by [ADR-0006](0006-open-access.md)
- **Date:** 2026-10-31

## Context

Analysts share threat intelligence as STIX 2.1 objects over TAXII 2.1, and as MISP events and feeds. Both formats carry TLP markings. Ravn should:

- show what *our own* and *our partners'* intelligence says about an indicator, next to the OSINT sources
- export results in formats other tools can import
- keep TLP markings intact all the way through

## Decision

- **Use the reference open-source libraries:**
  - OASIS `stix2` and `taxii2-client` for STIX and TAXII
  - `pymisp` for the MISP API
  - `misp-stix` for MISP↔STIX conversion
- **Keep a local intel store** in the SQLite database. It holds:
  - indicators from TAXII collections, MISP feeds, the MISP API and `/ravn import`, each with its source, TLP and validity
  - other STIX objects, such as the ATT&CK knowledge base
- **Expose the store as the `local_intel` pseudo-provider**, which lookup tasks query first.
- **Match only simple equality STIX patterns** against IoCs. Complex patterns are stored and displayed but not evaluated.
- **One TLP model** (`intel/tlp.py`) maps STIX marking-definitions (TLP 1.0 and 2.0) and MISP `tlp:*` tags. It is used both for enforcement and for writing markings into exports.
- **Load MITRE ATT&CK from its TAXII 2.1 server**, or from a local STIX bundle for offline use.

## Consequences

- Lookups show internal and partner intel with its original TLP, and the team ceiling still applies.
- Feed syncs need a scheduler and stored cursors (`feed_state`), plus expiry of old indicators.
- Imported files are untrusted input. Size, object-count and depth limits are mandatory.
- Full STIX pattern evaluation is out of scope. If it is ever needed, it gets its own ADR.
