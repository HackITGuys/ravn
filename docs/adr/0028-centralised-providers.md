# ADR-0028: Centralised providers return — Ravn holds the service keys and performs the queries for bots and MCP clients

- **Status:** Accepted, amended by [ADR-0029](0029-provider-libraries-for-complex-apis.md) (implementation mechanism: official client libraries for malpedia/virustotal/shodan)
- **Date:** 2026-12-17
- **Amends:** [ADR-0022](0022-remove-providers-feeds-subscribers.md) — only the provider removal
  is reversed; feed ingestion and alerting sinks stay with bot applications. Supersedes the
  "providers removed for good" wording where they conflict.

## Context

ADR-0022 removed the in-process providers on the theory that bots would each hold their own
source credentials and enrich on their side. That pushes every bot to manage, rotate and pay
for its own keys for every intelligence service — the opposite of a centralised gateway.
Ravn is the MCP/bot server: bots and assistants authenticate to **Ravn** (signed bot tokens,
ADR-0026/0027) and ask it to look indicators up. The queries to VirusTotal/Shodan/… must run
inside Ravn, with the keys in Ravn's environment or `/run/secrets` — never shipped to bots.

## Decision

1. **Providers come back as declarative YAML** in `providers/` (`RAVN_PROVIDERS_DIR` can add or
   override, same pattern as `lookups/`; built-ins ship in the image at `/app/providers`).
   A provider declares: `name`, `base_url` (https only), the IoC `accepts` list, the auth
   (`auth_header`, optional `auth_scheme`, and `key_env` — the env/Docker-secret variable
   holding the API key), `path_template` (`{ioc_type}`/`{value}`), a `verdict_path` into the
   JSON response plus a `verdict_map`, and a `timeout_seconds`.
2. **Key custody is central and redacted.** Keys are read with `read_secret(key_env)` (env or
   `/run/secrets/<name>`), registered in the log `REDACTOR`, sent only in the configured auth
   header to the provider's own `base_url`, never logged and never put in API errors or
   callback payloads. A provider without a key answers `status: "not_configured"`.
3. **The engine fans out per lookup.** `Engine.execute` runs every provider that accepts the
   indicator's type (still under the per-function lock, ADR-0025), never blocks on one failing
   (status + error, never an exception to the caller), aggregates the **worst** verdict, and
   stores it in the per-indicator lookup cache with its `entries`. Repeat questions are
   answered from the cache without re-querying the services (ADR-0025). The response envelope
   (`LookupResponse`) carries the flat `entries` list again (one per provider per indicator),
   and task callback pieces carry the same entries (ADR-0013-style, slimmed).
4. **Bots and MCP clients never see keys.** They authenticate to Ravn (ADR-0026) and receive
   the aggregated answer — REST `/v1`, `/bot/*`, MCP `/mcp` all run the same engine. Fire-and-
   forget callbacks (ADR-0025) deliver the enriched answer piece by piece plus the final task
   document. Feed ingestion and alerting remain bot-side (ADR-0022 unchanged there).
5. **No rate limiting** (unchanged, ADR-0025); `RAVN_CIDR_MAX_ADDRESSES`/`RAVN_TASK_MAX_IOCS` still
   cap expansion. Provider timeouts are per provider (`timeout_seconds`).

## Consequences

- `uv.lock` grows again if vendor SDKs return; the first slice uses plain `httpx` with declarative
  YAML, so no SDK dependency is needed to start. Per-source quirks become provider YAML, not code.
- The image carries no keys; they come from env/`/run/secrets` at deploy time (the Kustomize
  `ravn-secrets` Secret, `deploy/kustomize/base/ravn-secrets.env`).
- `docs/configuration.md` documents the provider-file schema; `env.example` has the provider-key
  section back; the SBOM/PURL rules (ADR-0021) apply to any new dependency.
- ADR-0022's bot contract for callbacks is unchanged; only the enrichment source moves back
  into Ravn.

## Implementation update (shipped providers)

The shipped provider set is the operator's final list: `abuseipdb`, `ipinfo`, `shodan`,
`criminalip`, `c99`, `urlscan`, `urlquery`, `virustotal`, `abusech` (ThreatFox), `malwarebazaar`,
`malpedia`, `nvd`, `vulncheck`, `github` (Advisory Database), `dependencytrack`, `otx`, `hibp`
(one provider querying both `/breachedaccount` and `/pastedaccount` per email — infoleak
search included; `path_map` values may be a list of paths, merged into one entry keyed by path)
(plus the inert `example` template). **MISP, FreshRSS, CIRCL and Mnemonic are removed as
providers** — feed sources / dropped; they stay with bot applications (ADR-0022).

Schema additions needed for real services, all declarative:

- `path_map` — per-IoC-type path templates (VirusTotal's `/ip_addresses` vs `/domains` vs
  `/files`; OTX's indicator-type paths). VirusTotal `url` lookups remain unsupported (VT
  identifies URLs by a base64url id, not the raw URL).
- `verdict_thresholds` — numeric verdict thresholds for score-based APIs (AbuseIPDB
  `abuseConfidenceScore`, VirusTotal `last_analysis_stats.malicious`); the most severe reached
  threshold wins. `verdict_map` keeps handling string values.
- `auth_query_param` — key as a query parameter instead of a header (Shodan's `key`, c99).
- `method: POST` + `body_json`/`body_form` — for POST-only APIs (abuse.ch ThreatFox/MalwareBazaar);
  body keys and values are templates, so MalwareBazaar's `{ioc_type}_hash` field works.
- `base_url_env` — self-hosted base URL from env/`/run/secrets` (DependencyTrack), still
  https-only; unset URL means `not_configured`, never a startup error.

Keyless public providers for domain/FQDN checks ship too: `certsh` (crt.sh), `caa` (CAA
records via DNS-over-HTTPS on dns.google) and `ctlogs` (Cert Spotter) — `key_env` is optional in
the schema; unset means the provider runs unauthenticated. MISP, FreshRSS, CIRCL and Mnemonic
are removed for now and tracked as future providers in TODO.md.

c99, urlquery, malpedia and vulncheck have best-effort endpoint shapes (no live API access in
the dev environment) — verify before relying on their data; a wrong endpoint surfaces as an
`http` status entry, never as a failed lookup.
