# TODO

Open and planned work for Ravn, in brief. The details live elsewhere:

- the simple how-to (keys, .env, queries, OpenClaw MCP, deploy, CI/CD): [docs/SIMPLE.md](docs/SIMPLE.md)
- the bot contract: [docs/bots.md](docs/bots.md)
- API tokens: [docs/api-tokens.md](docs/api-tokens.md)

Tick an item off in the same change that does it.

## Current scope: the API core

Ravn holds the intelligence-service keys and queries the providers centrally (ADR-0028,
amending ADR-0022); feeds and subscribers stay with bot applications
([docs/bots.md](docs/bots.md)). What the core does:

- [X] Lookup functions as YAML: `POST /v1/lookup/{function}` recognises one indicator and
  answers from the per-indicator lookup cache on repeats (ADR-0009 amended by 0022, ADR-0025)
- [X] Asynchronous tasks: `POST /v1/tasks` takes a block of text, answers `202` straight
  away, and every task and target carries its own UUIDv4; dispatch runs different functions in
  parallel and serializes same-type lookups on the engine's per-function lock (ADR-0010/0011 as
  amended, ADR-0025)
- [X] Per-call callback URL converted into a shared secret: `callback_secret` returned once,
  only its SHA-256 stored, signed delivery (`X-Ravn-Signature: v1=HMAC`) — piece by piece per
  finished target plus the whole task document, or the lookup response (ADR-0022, ADR-0025)
- [X] Stored results removed: no `results` table, no `GET /v1/results/{id}/json`; only
  individual lookups are cached, whole responses are not (ADR-0025)
- [X] API token management: `RAVN_ADMIN_SECRET` on `POST/GET/DELETE /v1/tokens` generates and
  revokes bearer tokens registered with a description — access key + token, token stored hashed
  only (ADR-0023, docs/api-tokens.md)
- [X] MCP over Streamable HTTP at `/mcp`: one tool per lookup function, same bearer tokens;
  simultaneous tool calls are each handled concurrently (ADR-0012, ADR-0025). Evaluated
  against the 2026-07-28 MCP spec: stdio + Streamable HTTP only, no WebSocket transport
- [X] Events logged to stdout (below WARNING) and stderr (WARNING+) so `docker logs` catches
  everything (ADR-0025)
- [X] Supply chain by PURL and digest: libraries named `pkg:pypi/…` in `uv.lock` and the image
  SBOM (CI verifies), images consumed by digest, SBOM + provenance attestation, grype scan and
  keyless cosign signature on pushed images (ADR-0021)
- [X] TLP dropped: `ravn.intel.tlp`, the `tlp` request fields, `RAVN_DEFAULT_QUERY_TLP` and the
  result labels are gone; Ravn just fetches and returns lookups (ADR-0024)
- [X] Centralised providers (ADR-0028, amending ADR-0022): declarative `providers/*.yaml`, API
  keys via `key_env` (env or `/run/secrets`, redacted), per-lookup fan-out with worst-verdict
  aggregation, verdicts in the answer's `entries[]`. Shipped: abuseipdb, ipinfo, shodan,
  criminalip, c99, urlscan, urlquery, virustotal, abusech (ThreatFox), malwarebazaar, malpedia,
  nvd, vulncheck, github, dependencytrack, otx, hibp (+ inert example). **MISP, FreshRSS,
  CIRCL and Mnemonic are removed as providers** — feed sources / dropped
- [ ] Verify the best-effort endpoints against the live APIs (no network in the dev env):
  c99, urlquery, malpedia, vulncheck, criminalip, dependencytrack. A wrong endpoint shows up
  as an `http` status entry, never as a failed lookup
- [ ] Future providers (removed for now, not wired): MISP (needs a TAXII/feed-style bot or a
  dedicated provider file), FreshRSS (feed reader — bot-side), CIRCL Passive DNS, Mnemonic
  (Mnemonic Argus). All become plain YAML additions under `providers/` later
- [ ] Keyless domain providers shipped and live: `certsh` (crt.sh), `caa` (CAA records via
  DNS-over-HTTPS), `ctlogs` (Cert Spotter CT logs) — all answer `domain`/FQDN, no key needed
- [ ] VirusTotal `url` lookups: VT needs the base64url id of the URL, not the raw URL — needs a
  value transform in the provider schema
- [X] Removed for good: feed ingestion (`feeds.yaml`, TAXII/MISP store),
  subscribers (`subscribers.yaml`, alerting sinks), the reply cache, the `/v1/scan` family,
  `/providers`, and the vendor SDKs in `uv.lock` (ADR-0022; superseded ADRs marked in
  [docs/adr/README.md](docs/adr/README.md)). Do not re-add them; feed/alert bots own that.

## Not verified yet

- [ ] First CI run of the current build: multi-arch image build, SBOM PURL check, grype scan,
  cosign signature and GHCR push. The Dockerfile's build steps were verified locally by
  replaying them with uv (locked wheels, non-editable project install, `ravn --check` from the
  resulting venv), but no container runtime was available in the dev environment
- [ ] A real bot end to end: register a `callback_url`, receive a signed delivery, verify the
  signature (tests cover this with respx; nothing has called a live bot yet)

## Bots (feeds/subscribers; providers are central again — ADR-0028)

- [ ] Reference bot skeleton (repo or template): calls `POST /v1/tasks` with a `callback_url`,
  verifies `X-Ravn-Signature` on every delivery (piece by piece + final, provider verdicts
  already in `entries[]`). Feed ingestion and alerting are the bot application's own business —
  there are no feed-ingest or alerting bots in this repo and none are planned here
  (ADR-0022, ADR-0025)
- [X] Signed bot access: `ravn_bt_…` bearer tokens and unique `/bot/hook/<id>.<sig>` webhook
  URLs issued with `RAVN_ADMIN_SECRET` on `/v1/bot/tokens` + `/v1/bot/webhooks`, lifetime 1–365
  days or forever, signed with the central ML-DSA-65 post-quantum key (`RAVN_BOT_SIGNING_KEY`, public half at
  `GET /v1/bot/jwks`) and verified on every request; `/bot/*` query surface included —
  [PLAN-TOKENIZATION.md](PLAN-TOKENIZATION.md), ADR-0026

## API core

- [ ] Stream task events over a WebSocket instead of the long-poll on `GET /v1/tasks/{id}/events?after=&wait=`
  — note: decided against for MCP (the 2026-07-28 spec has no WebSocket transport, ADR-0025);
  bots use REST (long-poll stays)
- [ ] Rate limiting — deliberately not implemented (ADR-0025); revisit only with a new ADR
- [ ] Audit log: an append-only record of who queried what, which token, where and when
- [ ] Decide where the OpenAPI schema is published as a versioned contract

## Security and operations

- [ ] Rotate the credentials currently sitting in the local `.env` (they belonged to the removed
  in-process providers and look live). The file is gitignored and excluded from the image, but
  treat the values as exposed. Add a secret scan (gitleaks or trufflehog) to CI
- [ ] Remote syslog output
- [ ] Digest-pinning the Dockerfile base images themselves (Dependabot can maintain digests
  once the manifests carry them); today tags are minor-pinned and releases are consumed by
  digest (ADR-0021)

## Housekeeping

- [X] Old pre-0022 docs removed: `docs/requirements.md` and `docs/project-description.md` deleted;
  the simple guide is [docs/SIMPLE.md](docs/SIMPLE.md)
- [ ] Wrap YAML parse errors in `load_lookups` consistently (a non-mapping file is now rejected
  with `LookupFileError`; keep it that way for every loader)
