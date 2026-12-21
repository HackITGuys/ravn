# Configuration

Ravn is configured in these places:

- **Environment variables** (`RAVN_*`): settings and the managed secrets.
- **Lookup files** in `lookups/`, plus any extra directory you set in `RAVN_LOOKUPS_DIR`.
- **A dotenv file** `.env` in the working directory: for running from a checkout only.

`ravn` reads `.env` when you start it from a checkout, which is what makes `uv run ravn --check`
see your secrets. A real environment variable always outranks it, and the container never reads
the file: there the values come from the environment or from `/run/secrets`. Copy
[env.example](../env.example) to `.env` to start; never commit it, and it is excluded from
the image.

A blank value counts as unset, so `RAVN_API_TOKEN=` leaves the API refusing every unauthorised
call and a blank managed secret disables its feature, exactly as if the variable were absent.

## Entrypoint

The console script `ravn` (`src/ravn/__main__.py:main`) has two modes:

| Invocation | What it does |

|---|---|

| `ravn` | Serves the REST API, the MCP endpoint and housekeeping |

| `ravn --check` | Validates the environment variables and the lookup files, warns about unset secrets, then exits. Exits non-zero and explains the problem if anything is wrong |

`python -m ravn` is equivalent to `ravn`. `ravn --check` is what CI runs. There are no
subcommands.

## The image

GitHub Actions builds Ravn and pushes it to **`ghcr.io/hackitguys/ravn`** for `linux/amd64`
and `linux/arm64`. Every pushed image carries an SBOM (every component named by its
`pkg:pypi/…` PURL, ADR-0021) and a provenance attestation, is scanned with trivy (the build
fails on HIGH/CRITICAL findings that have a known fix, per `trivy.yaml`) and is signed
keyless with cosign (`.github/workflows/build.yml`).
Locally you build the same image with `scripts/build-image.sh` or `docker compose up --build`.
**In production, reference the image by digest** — `ghcr.io/hackitguys/ravn@sha256:<digest>` —
not by tag (ADR-0021).

| Tag | Meaning |

|---|---|

| `latest` | Latest build of `main` |

| `X.Y.Z`, `X.Y` | Releases (git tags `vX.Y.Z`) |

| `sha-<short>` | A specific commit |

| Path / port | Purpose |

|---|---|

| `/data` | **Writable volume.** The SQLite database (lookup cache, tasks, tokens) and log files |

| `/run/secrets` | Docker secrets (optional, see below) |

| `8080/tcp` | REST API (`/v1`), the MCP endpoint (`/mcp`), `/health`, `/healthz`, `/readyz`, `/metrics` (when enabled) |

The container runs as a non-root user (uid 10001) and works with a read-only root filesystem
(`--read-only`, with `/tmp` as tmpfs). The image entrypoint is `ENTRYPOINT ["ravn"]` with no
`CMD`, so arguments pass through: `docker run <image> --check` runs the config check.

On Kubernetes, deploy with the Kustomize layout in [deploy/](../deploy/kustomize/) — see
[deploy-kubernetes.md](deploy-kubernetes.md) (the prebuilt image is pinned by digest there).

Single-host run with a bundled Redis for the event log — [docker-compose.yaml](../docker-compose.yaml):

```sh
cp env.example .env                 # set RAVN_API_TOKEN, RAVN_ADMIN_SECRET, RAVN_CALLBACK_MASTER_SECRET
docker compose up -d                # published image + Redis
docker compose up -d --build        # build the image from the Dockerfile first
docker compose run --rm ravn --check  # validate the configuration, then exit
```

or with plain docker:

```sh
docker run -d --name ravn --read-only --tmpfs /tmp \
  --env-file .env \
  -e RAVN_REDIS_URL=redis://your-redis:6379/0 \
  -v ravn-data:/data \
  -p 8080:8080 \
  ghcr.io/hackitguys/ravn@sha256:<digest>
```

## Secrets

Every setting can come from an environment variable or from a file in `/run/secrets/`. The
file is named after the variable, case-insensitively: for example
`/run/secrets/ravn_admin_secret`. Ravn reads these through pydantic-settings' `secrets_dir`.
Secret values are redacted from all log output.

## Environment variables

Every variable is prefixed `RAVN_`, and the prefix stays: in docker compose, Kubernetes or CI,
generic names such as `PORT` or `API_TOKEN` are exactly what other services set, and without a
prefix Ravn would silently read them (ADR-0018 keeps the reasoning). Unknown `RAVN_*` variables
are ignored, so an older deployment that still sets a removed variable starts normally.

### Core

| Variable | Default | Description |

|---|---|---|

| `RAVN_DATA_DIR` | `/data` | Database and log location |

| `RAVN_CONFIG_DIR` | `/config` | Reserved for operator-mounted configuration |

| `RAVN_LOOKUPS_DIR` | — | Extra lookup directory. Its files override built-in functions with the same `name` |

| `RAVN_BUILTIN_LOOKUPS_DIR` | `/app/lookups` in the image | Where the built-in lookup files are |

| `RAVN_PROVIDERS_DIR` | — | Extra provider directory. Its files override built-in providers with the same `name` |

| `RAVN_BUILTIN_PROVIDERS_DIR` | `/app/providers` in the image | Where the built-in provider files are |

| `RAVN_TASK_MAX_IOCS` | `20` | Indicators one `POST /v1/tasks` handles; the rest are counted as `skipped` |

| `RAVN_CIDR_MAX_ADDRESSES` | `16` | Addresses one `/v1/lookup/ip` request may expand a CIDR block or range to (max 256) |

| `RAVN_EVENT_WAIT_MAX_SECONDS` | `30` | Longest `GET /v1/tasks/{id}/events?wait=` holds the request open |

| `RAVN_RESULT_RETENTION` | `24h` | How long cached lookups, tasks and their events are kept (ADR-0025) |

| `RAVN_REDIS_URL` | — | Redis connection for the task event log (ADR-0015), e.g. `redis://localhost:6379/0` (`redis://`/`rediss://` only). Unset: the event log falls back to the SQLite `task_events` table |

| `RAVN_REDIS_KEY_PREFIX` | `ravn` | Prefix of every key Ravn writes to Redis |

### API, tokens and callbacks (ADR-0022, ADR-0023)

| Variable | Default | Description |

|---|---|---|

| `RAVN_API_HOST` / `RAVN_API_PORT` | `0.0.0.0` / `8080` | HTTP listener |

| `RAVN_API_TOKEN` | — | Bootstrap bearer token for the API and `/mcp` (secret). Unset: only tokens from `/v1/tokens` authenticate |

| `RAVN_ADMIN_SECRET` | — | Managed administrator secret: the bearer credential on `POST/GET/DELETE /v1/tokens` and the `/v1/bot/*` issuance endpoints, which generate and revoke API tokens and signed bot credentials (docs/api-tokens.md, ADR-0026). Unset: those endpoints refuse every call |

| `RAVN_BOT_SIGNING_KEY` | — | Managed ML-DSA-65 (post-quantum, FIPS 204) private key (PEM) that signs bot tokens and webhooks (ADR-0026). Unset: a key is generated once and persisted under `RAVN_DATA_DIR/bot_signing_key.pem` (0600) with a warning; the public half is served at `GET /v1/bot/jwks` |

| `RAVN_CALLBACK_MASTER_SECRET` | — | Managed master secret every per-call callback shared secret is derived from (ADR-0022). Unset: calls with a `callback_url` are refused with 422 |

| `RAVN_CALLBACK_TIMEOUT_SECONDS` | `10` | Per-attempt timeout of a callback delivery |

| `RAVN_METRICS_ENABLED` | `false` | Serve Prometheus metrics at `/metrics` |

### Logging

| Variable | Default | Description |

|---|---|---|

| `RAVN_LOG_LEVEL` | `NOTICE` | `0`–`7` or `EMERGENCY` … `DEBUG` (architecture.md §13) |

| `RAVN_LOG_FILE` | — | Path of the JSONL log file, e.g. `/data/logs/ravn.jsonl`. Not set = no file |

| `RAVN_LOG_FILE_MAX_BYTES` | `10485760` | Rotate at this size (10 MiB) |

| `RAVN_LOG_FILE_BACKUP_COUNT` | `5` | Rotated files to keep |

| `RAVN_LOG_STDOUT_FORMAT` | `text` | `text` or `json` (JSONL) for the stdout/stderr streams (ADR-0025) |

Events are written to **stdout** (below WARNING) and **stderr** (WARNING and above), so
`docker logs` catches everything; the optional `RAVN_LOG_FILE` is always JSONL.

## Lookup files

Each function is one YAML file. Built-in functions live in `lookups/` in the image;
`RAVN_LOOKUPS_DIR` can add or override them. Example: [lookups/ip.yaml](../lookups/ip.yaml).

```yaml
name: ip                       # 1-32 chars, lowercase, a-z 0-9 - _
description: "Recognise an IP address, a CIDR block or a range"   # max 100 characters
accepts: [ipv4, ipv6, cidr]    # IoC types from architecture.md §4
```

| Key | Required | Meaning |

|---|---|---|

| `name` | yes | Unique; the `{function}` of `POST /v1/lookup/{function}` and the MCP tool suffix |

| `description` | yes | English text, returned unchanged (max 100 characters) |

| `accepts` | yes | One or more IoC types from [architecture.md §4](architecture.md#4-data-model). `cidr` (a whole block such as `203.0.113.0/24`) is queried as one range by default — ADR-0030 |

`ravn --check` validates every file at startup and in CI. A lookup that loads is an MCP tool
automatically (ADR-0012), so nothing else needs changing.

## Provider files (ADR-0028)

Ravn holds the intelligence-service API keys and performs the queries centrally, so bots never
need their own service keys. Each provider is one YAML file; built-ins live in `providers/` in
the image, `RAVN_PROVIDERS_DIR` can add or override them. Example:
[providers/example.yaml](../providers/example.yaml).

```yaml
name: virustotal                  # unique; shows up in the answer's entries[]
description: "VirusTotal"        # max 100 characters
base_url: "https://www.virustotal.com"   # https only — the key must never leave this host
accepts: [ipv4, ipv6, domain, url, md5, sha1, sha256, sha512]
auth_header: "x-apikey"           # header the key is sent in
# auth_scheme: "Bearer"            # optional prefix for the key value
key_env: "RAVN_PROVIDER_VT_API_KEY"  # env var or /run/secrets/ravn_provider_vt_api_key
path_template: "/api/v3/{ioc_type}s/{value}"   # GET; {ioc_type} and {value} are substituted
verdict_path: "data.attributes.last_analysis_stats.malicious"  # dot path into the JSON response
verdict_map:                      # provider value -> verdict (malicious|suspicious|harmless|unknown)
  malicious: malicious
timeout_seconds: 10
```

| Key | Required | Meaning |

|---|---|---|

| `name` | yes | Unique; the `provider` field of the answer's `entries[]` |

| `description` | yes | English text (max 100 characters) |

| `base_url` | one of the two, unless `library` | `https://` only; the key is sent to this host and no other |

| `base_url_env` | one of the two | Env var / Docker secret holding the base URL (self-hosted services such as DependencyTrack, still `https://`). Unset: the provider answers `status: "not_configured"` |

| `method` | no | `GET` (default) or `POST` |

| `body_json` | POST only | POST body as a JSON object — or a JSON array when the value is a list (e.g. ipinfo's `/batch` takes `["{value}"]`, ADR-0030); entries are templates (`{ioc_type}`, `{value}`) |

| `body_form` | POST only | POST body as urlencoded form fields; keys and values are templates. Exactly one of `body_json`/`body_form` when `method: POST` |

| `accepts` | yes | IoC types this provider answers — including `cidr` when the provider has a whole-range endpoint (ADR-0030) |

| `auth_header` | no | Header carrying the key (needs `key_env`) |

| `auth_scheme` | no | Optional prefix for the key value (e.g. `Bearer`) |

| `auth_query_param` | no | Query parameter carrying the key instead of a header (e.g. Shodan's `key`; needs `key_env`) |

| `key_env` | no | Env var / Docker secret holding the API key; the value is redacted from all logs. Set but empty: `status: "not_configured"`. **Unset: a keyless public provider** (crt.sh, CAA via DoH, Cert Spotter) that runs unauthenticated |

| `path_template` | yes, unless `library` | Request path; `{ioc_type}` and `{value}` are substituted (URL-encoded) |

| `path_map` | no | Per-IoC-type overrides (key = IoC type) overriding `path_template` — for APIs whose endpoint differs per type (VirusTotal: `/ip_addresses` vs `/domains` vs `/files`). A string value is a path template; a **list** queries each path and merges the answers into one entry with `data` keyed by path (HIBP: `breachedaccount` + `pastedaccount` for one email); a **mapping** is a full per-type request override `{path, method, body_json, body_form}` — e.g. ipinfo answers IPs with `GET /{value}/json` but a CIDR with `POST /batch` and the block in a JSON array body (ADR-0030). A CIDR `{value}` keeps its `/` literal in the path |

| `verdict_path` | no | Dot path into the JSON response; empty = enrichment only, verdict stays `unknown` |

| `verdict_map` | no | String response value → verdict mapping; unmapped values become `unknown` |

| `library` | no | Official client library backing the provider (ADR-0029): `library: shodan` for the `shodan` package (achillean/shodan-python, the library behind the shodan CLI), `library: virustotal` for `vt-py`. When set, `path_template`/`path_map`/bodies and `base_url` are optional — the library knows its own endpoint; the key still comes from `key_env` and unset means `not_configured` |

| `verdict_thresholds` | no | Numeric verdict → minimum value at `verdict_path` (e.g. VirusTotal's malicious-engine count: `malicious: 5, suspicious: 1`); the most severe reached threshold wins |

| `timeout_seconds` | no | Per-request timeout (default 10) |

`ravn --check` validates every provider file at startup and in CI. A lookup's verdict is the
worst of its providers' verdicts.

Shipped providers (one file each): `abuseipdb`, `ipinfo`, `shodan`, `criminalip`, `c99`,
`urlscan`, `urlquery`, `virustotal`, `abusech` (ThreatFox), `malwarebazaar`, `malpedia`, `nvd`,
`vulncheck`, `github` (Advisory Database), `dependencytrack`, `otx`, `hibp` (breach +
infoleak/paste search in one provider), plus the keyless
domain checkers `certsh` (crt.sh), `caa` (CAA records via DNS-over-HTTPS) and `ctlogs` (Cert
Spotter CT logs), and the inert `example` template. **MISP, FreshRSS, CIRCL and Mnemonic are
removed as providers** (TODO lists them as future providers) — feed sources / dropped. c99,
urlquery, malpedia, vulncheck and DependencyTrack have best-effort endpoint shapes or empty
keys — verify against the live APIs before relying on their data (a wrong endpoint shows up as
an `http` status entry, never as a failed lookup). Whole-CIDR queries (ADR-0030) are wired for
`shodan` (one `net:` search for the whole block), `criminalip` (`/v1/cidr/report/{cidr}`) and
`ipinfo` (`POST /batch` with the block in a JSON array); any other provider can opt in with
`accepts: [cidr]` plus a `path_map.cidr` entry or a library branch.

## Removed configuration

Gone with ADR-0022/0023 and **not coming back**: `feeds.yaml`, `subscribers.yaml`, the reply cache
settings (`RAVN_CACHE_TTL`, …), the circuit breaker, the provider reachability probe and the
per-provider overrides — feed ingestion and alerting live in the bot applications. Provider
credentials are **not** removed anymore (ADR-0028): they come from each provider file's `key_env`.
Unknown `RAVN_*` variables are ignored, so an old `.env` still starts.
