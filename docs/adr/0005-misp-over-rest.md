# ADR-0005: MISP over its REST API; MISP↔STIX conversion deferred

- **Status:** Accepted (amends [ADR-0004](0004-stix-taxii-misp-intel-store.md))
- **Date:** 2026-11-01

## Context

ADR-0004 named `pymisp` for the MISP API and `misp-stix` for MISP↔STIX conversion. While building
v0.1 it turned out that Ravn needs only a small part of the MISP API:

- `attributes/restSearch` for lookups and API feeds
- the feed format (`manifest.json` plus event files)
- writing an event in MISP core format

`pymisp` is synchronous and large, and Ravn's own HTTP layer already gives every provider rate
limits, retries, timeouts, an SSRF allowlist and secret handling.

## Decision

- Talk to MISP with Ravn's own small client on httpx (`providers/misp.py`, `intel/misp.py`).
  `pymisp` is not a dependency.
- `export` writes native MISP events and STIX bundles directly.
- Conversion between MISP and STIX with `misp-stix` (FR-INT-07) is **deferred**.
- The rest of ADR-0004 stands: STIX through OASIS `stix2`, TAXII through `taxii2-client`, the
  local intel store, and the TLP model.

## Consequences

- One HTTP code path for every source, and fewer dependencies.
- MISP features beyond search, feeds and export (galaxies, sightings, object templates) need code
  of our own, or a later decision to adopt `pymisp`.
- FR-INT-07 stays open until `misp-stix` conversion is added.
