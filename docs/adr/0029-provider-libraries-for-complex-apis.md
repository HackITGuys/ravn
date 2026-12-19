# ADR-0029: Provider implementation strategy — declarative REST by default, official client libraries for complex APIs (Malpedia, VirusTotal, Shodan)

- **Status:** Accepted
- **Date:** 2026-12-18
- **Amends:** [ADR-0028](0028-centralised-providers.md) — only the *implementation mechanism* of a
  provider changes; key custody, fan-out, verdict aggregation and the response envelope are
  unchanged.

## Context

ADR-0028 made every provider a declarative YAML file over plain `httpx`: one `path_template`
(or `path_map`) per IoC type. That is right for simple, single-endpoint APIs — but it drifts
on services whose API surface is large or whose paths/auth are non-obvious. The Malpedia
provider shipped with a wrong host and a wrong path shape for exactly this reason, and a
"full implementation" of Malpedia (actor/family find and list, sample info/raw/zip) is dozens
of endpoints — hand-rolling each as a template is less consistent than calling the vendor's own
client. VirusTotal and Shodan sit in the same category: both publish maintained Python
libraries (`vt-py`, `shodan`) that track the real API, including quirks (VirusTotal's
base64url URL ids, Shodan's query syntax) that YAML templates express badly.

## Decision

1. **Default stays declarative YAML REST** (ADR-0028 schema, plain `httpx`) for simple APIs:
   abuseipdb, ipinfo, criminalip, c99, urlscan, urlquery, abusech (ThreatFox/MalwareBazaar),
   nvd, vulncheck, github, dependencytrack, otx, hibp, and the keyless certsh/caa/ctlogs.
2. **Complex APIs use their official client library**, declared in the provider file with a
   `library:` field, with a thin in-repo adapter that implements the *same* provider contract
   (`query(definition, key, ioc) -> ProviderEntry`):
   - `malpedia` → the `malpedia` PyPI package (successor of `malpediaclient`; the
     `malpediaclient` 0.4.0 shim is deprecated — depend on `malpedia`).
   - `virustotal` → `vt-py`.
   - `shodan` → `shodan`.
   These three move to libraries first; the rest stay YAML REST for now.
3. **Key custody is unchanged.** The key still comes from `key_env` via `read_secret`, is
   registered in the log `REDACTOR`, is passed only to the library client's constructor, and
   is never logged or leaked into errors/callbacks. Unset or empty key →
   `status: "not_configured"`, identical to YAML providers.
4. **The engine sees no difference.** Library-backed adapters return the same `ProviderEntry`
   with `status`/`verdict`/`entries` data, apply the provider's `timeout_seconds`, map library
   exceptions to an `error` status entry (never an exception to the caller), and feed the same
   worst-verdict aggregation and lookup cache (ADR-0025). Verdict extraction still uses
   `verdict_path`/`verdict_map`/`verdict_thresholds` against the parsed response.
5. **Fallback within an adapter:** if the library lacks a call the lookup needs, that one
   call may go through `httpx` directly against the provider's `base_url` (https only), noted
   in the provider file's comment — the library is the default, not a straitjacket.

## Consequences

- `uv.lock` grows by `malpedia`, `vt-py` and `shodan`; the PURL/SBOM rules (ADR-0021) and
  renovate apply to them like any dependency, and versions stay pinned in the lockfile.
- The provider YAML for the three library-backed providers shrinks to identity + `library:` +
  auth + accepts; per-IoC-type routing that the library handles internally (VirusTotal
  `/ip_addresses` vs `/domains` vs `/files`) no longer needs `path_map`.
- Malpedia's full API surface (actor/family search, sample raw/zip behind a registered token)
  becomes reachable through the client where the indicator model allows it; sample `raw`/`zip`
  still never enter the JSON response envelope.
- A library bug or breaking release is a dependency upgrade issue (renovate + `ravn --check`),
  not a provider-schema change; a wrong library call surfaces as an `http`/`error` status
  entry in `entries[]`, never as a failed lookup.
- ADR-0028's schema documentation in `docs/configuration.md` gains one optional field
  (`library`); every other rule — central keys, redaction, `not_configured`, worst-verdict
  aggregation — is unchanged.
