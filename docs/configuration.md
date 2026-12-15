# Configuration

Ravn is configured in these places:

- **Environment variables** (`RAVN_*`): settings and credentials.
- **A YAML file** in `RAVN_CONFIG_DIR` (default `/config`): `feeds.yaml`.
- **Lookup files** in `lookups/`, plus any extra directory you set in `RAVN_LOOKUPS_DIR`, and **subscribers** in `config/subscribers.yaml`.
- **A dotenv file** `.env` in the working directory: for running from a checkout only.

`ravn` reads `.env` when you start it from a checkout, which is what makes `uv run ravn --check` see your keys. A real environment variable always outranks it, and the container never reads the file: there the values come from the environment or from `/run/secrets`. Copy `env.example` to `.env` to start; never commit it, and it is excluded from the image.

A blank value counts as unset, so `RAVN_API_TOKEN=` leaves the API refusing every `/v1` and `/mcp` call and a blank provider credential leaves that source disabled, exactly as if the variable were absent.

## Entrypoint

The console script `ravn` (`src/ravn/__main__.py:main`) has two modes:

| Invocation | What it does |
|---|---|
| `ravn` | Serves the REST API, the feed poller, housekeeping and the reachability check |
| `ravn --check` | Validates the environment variables, the lookup files, `subscribers.yaml` and `feeds.yaml`, then exits. Exits non-zero and explains the problem if anything is wrong |

`python -m ravn` is equivalent to `ravn`. `ravn --check` is what CI runs. There are no subcommands.

## The image

GitHub Actions builds Ravn and pushes it to **`ghcr.io/hackitguys/ravn`** for `linux/amd64` and `linux/arm64`.

| Tag | Meaning |
|---|---|
| `latest` | Latest build of `main` |
| `X.Y.Z`, `X.Y` | Releases (git tags `vX.Y.Z`) |
| `sha-<short>` | A specific commit |

| Path / port | Purpose |
|---|---|
| `/data` | **Writable volume.** Holds the SQLite database (provider cache, intel store, results, tasks) and log files. The persistent reply cache and the task event log live in Redis (`RAVN_REDIS_URL`), not here |
| `/config` | `feeds.yaml` and `subscribers.yaml` (mount read-only) |
| `/run/secrets` | Docker secrets (optional, see below) |
| `8080/tcp` | REST API (`/v1`), the MCP endpoint (`/mcp`), `/providers`, `/health`, `/healthz`, `/readyz`, `/metrics` (when enabled) |

The container runs as a non-root user and works with a read-only root filesystem (`--read-only`, with `/tmp` as tmpfs). The image entrypoint is `ENTRYPOINT ["ravn"]` with no `CMD`.

```sh
docker run -d --name ravn --read-only --tmpfs /tmp \
  --env-file .env \
  -v ravn-data:/data -v ./config:/config:ro \
  -p 8080:8080 \
  ghcr.io/hackitguys/ravn:latest
```

## Secrets

Every setting can come from an environment variable or from a file in `/run/secrets/`. The file is named after the variable, case-insensitively: for example `/run/secrets/ravn_virustotal_api_key`. Ravn reads these through pydantic-settings' `secrets_dir`. Secret values are redacted from all log output. The same applies to the secrets the alerting subscribers reference by name in `subscribers.yaml` (`*_env` keys): the environment variable wins, `/run/secrets/<lowercase name>` is the fallback.

## Environment variables

Every variable is prefixed `RAVN_`, and the prefix stays. The reason is not that the variables belong to Ravn — they do — but that an environment is shared: in docker compose, Kubernetes or CI, generic names such as `PORT`, `API_TOKEN`, `LOG_LEVEL` or `REDIS_URL` are exactly what other services and tooling set, and without a prefix Ravn would silently read them. The prefix namespaces Ravn's variables, matches the `/run/secrets` naming (the file is the lowercased variable name), and makes the "unknown `RAVN_*` variables are ignored" rule safe.

Unknown `RAVN_*` variables are ignored, so an older deployment that still sets a removed variable (for example `RAVN_DISCORD_TOKEN`) starts normally.

### Core

| Variable | Default | Description |
|---|---|---|
| `RAVN_DATA_DIR` | `/data` | Database and log location |
| `RAVN_CONFIG_DIR` | `/config` | Location of `feeds.yaml` and `subscribers.yaml` |
| `RAVN_LOOKUPS_DIR` | — | Extra lookup directory. Its files override built-in functions with the same `kind` and `name` |
| `RAVN_BUILTIN_LOOKUPS_DIR` | `/app/lookups` in the image | Where the built-in lookup files are (rarely changed) |
| `RAVN_DEFAULT_QUERY_TLP` | `green` | Default `tlp` of a query when the request sets none |
| `RAVN_TASK_MAX_IOCS` | `20` | Indicators one `POST /v1/tasks` handles; the rest are counted as `skipped` |
| `RAVN_EVENT_WAIT_MAX_SECONDS` | `30` | Longest `GET /v1/tasks/{id}/events?wait=` holds the request open |
| `RAVN_LOOKUP_TIMEOUT_SECONDS` | `15` | Overall timeout for one lookup; a task inherits it |
| `RAVN_CIDR_MAX_ADDRESSES` | `16` | Addresses one `/v1/lookup/ip` request may expand a CIDR block or range to (max 256) |
| `RAVN_PROVIDER_TIMEOUT_SECONDS` | `10` | Default timeout per provider call |
| `RAVN_RESULT_RETENTION` | `24h` | How long results, tasks and their events are kept |
| `RAVN_IMPORT_MAX_BYTES` | `5242880` | Maximum size of one imported file (5 MiB) |
| `RAVN_IMPORT_MAX_OBJECTS` | `10000` | Maximum objects per imported file |
| `RAVN_PROVIDERS_DISABLED` | — | Comma-separated provider names to switch off even if configured |
| `RAVN_CIRCUIT_FAILURES` / `RAVN_CIRCUIT_COOLDOWN_SECONDS` | `5` / `60` | Circuit breaker threshold and cooldown |
| `RAVN_HEALTH_CHECK_INTERVAL` | `5m` | How often the background reachability check probes every provider endpoint. `0` switches the check off ([architecture.md §14](architecture.md#14-health-provider-status-and-reachability)) |
| `RAVN_HEALTH_PROBE_TIMEOUT_SECONDS` | `3` | How long one probe may take before the endpoint counts as unreachable |
| `RAVN_REDIS_URL` | — | Connection for Redis, e.g. `redis://localhost:6379/0` (`redis://` or `rediss://` only): one shared client serves the persistent reply cache ([ADR-0014](adr/0014-redis-reply-cache.md), [ADR-0016](adr/0016-reply-cache-per-provider-keys.md), FR-ENG-14) and the task event log ([ADR-0015](adr/0015-redis-event-log.md)). Unset: no reply cache — only the per-provider SQLite cache runs — and the event log falls back to the SQLite `task_events` table |
| `RAVN_REDIS_KEY_PREFIX` | `ravn` | Prefix of every key Ravn writes to Redis |
| `RAVN_CACHE_TTL` | `72h` | How long a valid reply is cached in Redis (FR-ENG-14) |
| `RAVN_CACHE_ERROR_TTL` | `5m` | How long a failed lookup is cached in Redis: much less than a valid reply |

### API

| Variable | Default | Description |
|---|---|---|
| `RAVN_API_HOST` / `RAVN_API_PORT` | `0.0.0.0` / `8080` | HTTP listener |
| `RAVN_API_TOKEN` | — | Bearer token for the REST API and the MCP endpoint at `/mcp` (secret). Anyone with it can run every task ([ADR-0006](adr/0006-open-access.md)). Not set = every `/v1` and `/mcp` call is refused |
| `RAVN_METRICS_ENABLED` | `false` | Serve Prometheus metrics at `/metrics` |

### Logging

| Variable | Default | Description |
|---|---|---|
| `RAVN_LOG_LEVEL` | `NOTICE` | `0`–`7` or `EMERGENCY`, `ALERT`, `CRITICAL`, `ERROR`, `WARNING`, `NOTICE`, `INFO`, `DEBUG`. See [architecture.md §13](architecture.md#13-logging) |
| `RAVN_LOG_FILE` | — | Path of the JSONL log file, e.g. `/data/logs/ravn.jsonl`. Not set = no file |
| `RAVN_LOG_FILE_MAX_BYTES` | `10485760` | Rotate at this size (10 MiB) |
| `RAVN_LOG_FILE_BACKUP_COUNT` | `5` | Rotated files to keep |
| `RAVN_LOG_STDOUT_FORMAT` | `text` | `text` or `json` (JSONL) |

### Providers

#### Credentials

A provider is enabled **only when the settings it needs are present**. Credentials come from the
environment or from `/run/secrets/` (see [Secrets](#secrets) above); Ravn never writes them
back. Four cases:

- **Needs a credential** — most sources. Without it the provider is disabled: the engine does not
  call it, no quota is spent, and every row it would have answered carries
  `not configured: set RAVN_<NAME>`. That is a skip with a reason, not an error, so the task still
  answers 200 and the remaining sources are unaffected.
- **Credential raises the quota** (`urlscan`, `nvd`, `free tier` in the report). The source answers
  without a key at a lower limit, so the provider stays on and uses what it can get. NVD allows 5
  requests per 30 s without a key and 50 with one.
- **No credential** (`local_intel`, `attack`, `epss`, `cisa_kev`). Always on; switch off with
  `RAVN_PROVIDERS_DISABLED`.
- **Self-hosted** (`misp`) needs an address *and* a key. Either one alone leaves it off, and the
  report names both.

`ravn --check` prints the resulting matrix and exits:

```
providers: 6 of 26 enabled
  on  attack                 ready
  off misp                   set RAVN_MISP_API_KEY, RAVN_MISP_URL
  on  nvd                    free tier (no RAVN_NVD_API_KEY)
warning: lookup hash has no enabled provider; every row will be skipped
```

A credential for a source Ravn cannot query yet is read and then ignored: no provider uses it, no
call is made. In v0.1 that covers CriminalIP, Malpedia, GitHub Advisory,
Dependency-Track, CIRCL Passive DNS, mnemonic, Have I Been Pwned and FreshRSS — see the *In code*
column of [project-description.md §4](project-description.md#4-services).

Every provider also accepts these per-provider overrides (environment only, not secrets files). `<PROVIDER>` is the provider's name from [providers.md](providers.md#names-in-lookup-files-implemented-in-v01) in upper case, e.g. `RAVN_ABUSECH_THREATFOX_TLP`:

- `RAVN_<PROVIDER>_TLP`: overrides its default TLP.
- `RAVN_<PROVIDER>_TIMEOUT_SECONDS`: overrides its timeout.
- `RAVN_<PROVIDER>_CACHE_TTL`: overrides its cache lifetime.

| Variable(s) | Provider |
|---|---|
| `RAVN_ABUSEIPDB_API_KEY` | AbuseIPDB |
| `RAVN_IPINFO_TOKEN`, `RAVN_IPINFO_TIER` (`lite`\|`max`, default `lite`) | ipinfo |
| `RAVN_SHODAN_API_KEY` | Shodan |
| `RAVN_CRIMINALIP_API_KEY` | CriminalIP |
| `RAVN_C99_API_KEY` | c99.nl |
| `RAVN_URLSCAN_API_KEY`, `RAVN_URLSCAN_DEFAULT_VISIBILITY` (default `private`) | urlscan.io |
| `RAVN_URLQUERY_API_KEY` | urlquery.net |
| `RAVN_VIRUSTOTAL_API_KEY`, `RAVN_VIRUSTOTAL_ALLOW_UPLOAD` (default `false`) | VirusTotal |
| `RAVN_ABUSECH_AUTH_KEY`, `RAVN_ABUSECH_MALWAREBAZAAR_TIER` (`community`\|`business`, default `community`) | abuse.ch (all platforms) |
| `RAVN_MALPEDIA_API_KEY` (optional) | Malpedia |
| `RAVN_NVD_API_KEY` (optional, recommended) | NVD |
| `RAVN_VULNCHECK_API_KEY` | VulnCheck |
| `RAVN_GITHUB_TOKEN` (optional) | GitHub Advisory Database |
| `RAVN_DEPENDENCYTRACK_URL`, `RAVN_DEPENDENCYTRACK_API_KEY`, `RAVN_DEPENDENCYTRACK_VERIFY_TLS` | Dependency-Track |
| `RAVN_MISP_URL`, `RAVN_MISP_API_KEY`, `RAVN_MISP_VERIFY_TLS` | MISP |
| `RAVN_OTX_API_KEY` | AlienVault OTX |
| `RAVN_CIRCL_PDNS_USER`, `RAVN_CIRCL_PDNS_PASSWORD` | CIRCL Passive DNS |
| `RAVN_MNEMONIC_API_KEY` (optional) | mnemonic PassiveDNS |
| `RAVN_HIBP_API_KEY` | Have I Been Pwned |
| `RAVN_FRESHRSS_URL`, `RAVN_FRESHRSS_USER`, `RAVN_FRESHRSS_API_PASSWORD`, `RAVN_FRESHRSS_VERIFY_TLS` | FreshRSS |

`RAVN_MISP_URL` and `RAVN_MISP_API_KEY` are both required for MISP. The entries above that have no provider in v0.1 (CriminalIP, Malpedia, GitHub, Dependency-Track, CIRCL, mnemonic, HIBP, FreshRSS) are inert until that provider is built.

## `feeds.yaml`

Feeds that fill the local intel store. Example: [config/feeds.example.yaml](../config/feeds.example.yaml).

```yaml
feeds:
  - name: mitre-attack-enterprise
    type: taxii21
    url: https://attack-taxii.mitre.org/api/v21/
    collection: "Enterprise ATT&CK"   # collection title or ID
    purpose: attack                    # loads the ATT&CK knowledge base, not indicators
    interval: 24h
    default_tlp: clear
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Unique feed name, shown as "seen in feed *name*" |
| `type` | yes | `taxii21`, `misp_feed` or `misp_api` |
| `url` | yes | TAXII API root, MISP feed base URL or MISP instance URL |
| `collection` | `taxii21` | Collection title or ID |
| `auth` | no (`misp_api`: yes, with `token_env`) | `{type: basic, username_env, password_env}` or `{type: bearer, token_env}` (values come from env or secrets) |
| `filters` | `misp_api` | E.g. `{published: true, to_ids: true, last: 30d}` |
| `purpose` | no | `indicators` (default) or `attack` |
| `interval` | yes | Poll interval: `30m`, `6h`, `24h`, … (at least `5m`) |
| `default_tlp` | yes | TLP for objects that carry no marking |
| `max_age` | no (`90d`) | Indicators older than this expire |
| `verify_tls` | no (`true`) | Only for self-hosted servers |

## Lookup files

Each function is one YAML file. Built-in functions live in `lookups/` in the image;
`RAVN_LOOKUPS_DIR` can add or override them. Example: [lookups/ip.yaml](../lookups/ip.yaml).

```yaml
name: ip                       # function name: 1-32 chars, lowercase, a-z 0-9 - _
kind: lookup                   # lookup | scan
description: "Enrich an IP address, a CIDR block or a range"   # shown as-is; never translated
accepts: [ipv4, ipv6]          # IoC types
timeout_seconds: 30
verdict:
  strategy: worst              # worst | weighted
  # weights: {abuseipdb: 2, shodan: 1}   # only for `weighted`
providers:
  - name: local_intel
  - name: abuseipdb
    params: {max_age_days: 90}
  - name: shodan
    optional: true             # silently skip if not configured, instead of listing it as "not configured"
```

A scan shares its name with a lookup, keeps `providers` empty, and lists the sources that may
submit in `submit`. It runs the lookup's sources first and only submits when none of them had
a report ([ADR-0009](adr/0009-endpoint-families.md), [ADR-0010](adr/0010-async-tasks-and-subscribers.md)):

```yaml
name: url                      # same name as the lookup it extends
kind: scan
description: "Look a URL up, then scan it when no source has a report yet"
accepts: [url]                 # must match the lookup's accepts
submit:
  - name: urlscan
  - name: virustotal
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Unique per `kind`; the `{function}` of `POST /v1/lookup/{function}` and `POST /v1/scan/{function}` |
| `kind` | yes | `lookup` reads what sources already know. `scan` may also submit, and is refused for queries at AMBER or higher |
| `description` | yes | English text, returned unchanged (max 100 characters) |
| `accepts` | yes | One or more IoC types from [architecture.md §4](architecture.md#4-data-model) |
| `timeout_seconds` | no | Overrides `RAVN_LOOKUP_TIMEOUT_SECONDS` |
| `verdict.strategy` | no (`worst`) | How provider verdicts are combined |
| `providers[]` | `lookup` | The lookup pass, in the order the sources are asked |
| `submit[]` | `scan` | The sources that may be asked for a new scan; only providers with `supports_submit` |
| `providers[].name` / `submit[].name` | yes | A provider name from [providers.md](providers.md) |
| `providers[].params` | no | Provider-specific parameters |
| `providers[].optional` | no (`false`) | Hide this provider when it is not configured |

`ravn --check` validates every file at startup and in CI: unknown providers, a scan without a
matching lookup, a scan that declares its own `providers`, an empty `accepts`, and weights for
a provider the file does not name are all configuration errors.

## Subscribers

`config/subscribers.yaml` names the sinks a finished task may be published to. A request
selects them by name with `{"subscribers": ["siem"]}`; there is no way for a caller to name a
URL, because Ravn must not fetch addresses a caller chose (NFR-SEC-02). Example:
[config/subscribers.example.yaml](../config/subscribers.example.yaml).

```yaml
subscribers:
  - name: audit               # 1-32 chars, lowercase, a-z 0-9 - _
    kind: log                 # one NOTICE line per task
  - name: siem
    kind: spool               # one JSON line per task, appended to the file
    path: /data/spool/siem.jsonl
  - name: partner
    kind: webhook             # POST the task document to this URL
    url: https://partner.example.com/ravn/hook
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | The value a request puts in `subscribers` |
| `kind` | yes | One of the kinds below |
| `path` | `spool` | File the JSON lines are appended to. Its directory is created if missing |
| `url` | `webhook` | Destination. Must start with `https://`. Use `url_env` when it embeds a secret |
| `url_env` | `webhook` and the chat webhook kinds | Name of the environment variable (or `/run/secrets` file) holding the destination URL |

A publication is one task document, sent once when the task reaches `finished` or `failed`. A
sink that fails is logged and skipped; it never fails the task. Without this file there are no
subscribers, and `"subscribers"` in a request is a 422.

### Alerting kinds (ADR-0018)

Besides `log`, `spool` and `webhook`, a subscriber may be an alerting sink. **Secrets never
appear in this file**: every `*_env` key names the environment variable that holds the secret
(the value is read from the environment, else `/run/secrets/<lowercase name>`), and
`ravn --check` fails when a named variable is unset — the message names the variable, never
the value. The chat sinks send a sanitised, length-capped text rendering of the task document
(Discord refuses content over 2000 characters, so the cap is 1900); `mqtt` and `ntfy` send the
text rendering by default and the full task document with `format: json`.

| `kind` | What it does | Keys |
|---|---|---|
| `mattermost` | POST `{"text": …}` to the Mattermost incoming webhook | `url_env` (required), `channel`, `username` |
| `slack` | POST `{"text": …}` to the Slack incoming webhook | `url_env` (required), `channel`, `username` |
| `discord` | POST `{"content": …}` to the Discord incoming webhook | `url_env` (required), `username` |
| `teams` | POST a MessageCard to the Teams incoming webhook | `url_env` (required), `theme_color` (six hex digits), `title` |
| `discord_app` | POST as a Discord bot to `https://discord.com/api/v10/channels/{channel_id}/messages` with `Authorization: Bot …` | `token_env` (required, the bot token), `channel_id` (required, a 17–20 digit snowflake) |
| `mqtt` | Publish to `topic` on every entry of `servers` (paho-mqtt, one-shot, TLS on by default) | `topic` (required), `servers` (required, non-empty), `qos` 0–2, `retain`, `format` |
| `ntfy` | POST to `{server}/{topic}` on an NTFY server | `server` (required, `https://`), `topic` (required), `title`, `priority` (1–5 or min/low/default/high/max), `format`; auth is exactly one of `token_env` (Bearer) or `username_env` + `password_env` (Basic), or none at all |

`servers[]` entries are `{host, port (default 8883), tls (default true), username_env,
password_env}` — the credentials are env var names too. Example for every kind:
[config/subscribers.example.yaml](../config/subscribers.example.yaml), example variable names in
[env.example](../env.example).

### Response kinds (ADR-0020)

The app-bot kinds answer a task **inline where it was asked from**. `POST /v1/tasks` and
`POST /v1/scan/{function}` take an optional `origin` in the body:

```yaml
{"text": "8.8.8.8", "subscribers": ["teamsbot"],
 "origin": {"platform": "teams", "channel_id": "19:…@thread.tacv2", "message_id": "1370…", "thread_id": "1369…"}}
```

The origin is stored on the task and published with the task document. When the finished task's
origin matches the kind's platform, the answer is a reply to that message — Slack `thread_ts`,
Mattermost `root_id`, Teams Bot Framework `replyToId` (`…/activities/{message_id}`), Discord
`message_reference` — so it shows up as a response to the question, also for a scan task that
has completed. Without a matching origin, the kinds post to their configured `channel_id`.
The payload is the **raw task document as JSON** (sanitised, capped at 1900 chars), not a
rendering; formatting it per platform is a later change.

| `kind` | What it does | Keys |
|---|---|---|
| `slack_app` | POST `chat.postMessage` to the fixed `https://slack.com/api` base as a bot, with `thread_ts` from the origin when there is one | `token_env` (required, the bot token), `channel_id` (fallback channel) |
| `mattermost_app` | POST `{server}/api/v4/posts` as a bot, with `root_id` from the origin when there is one | `token_env` (required), `server` (required, `https://`, the self-hosted Mattermost), `channel_id` (fallback) |
| `teams_app` | POST a Bot Framework `message` activity to the `url_env` service URL: `…/v3/conversations/{channel_id}/activities/{message_id}` replies inline to the origin's message; `…/activities` posts to the conversation | `url_env` (required, the service URL, e.g. `https://smba.trafficmanager.net/apis`), `token_env` (required), `channel_id` (fallback conversation id) |
| `discord_app` | With a Discord `origin` + `message_id`: reply inline via `message_reference` (raw data). Without: the rendered alert to the configured channel, as in ADR-0018 | `token_env` (required), `channel_id` (required, a snowflake) |

The bots never talk to a caller-supplied host: Slack and Discord use fixed API bases, Mattermost
and Teams use the operator-configured `server` / `url_env` (NFR-SEC-02). The bot front end itself is
an external program: it calls `POST /v1/tasks` (or `/v1/scan/{function}`) with its own
`origin`, and Ravn answers inline when the task finishes.
