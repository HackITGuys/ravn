# Configuration

Ravn is configured in three places:

- **Environment variables** (`RAVN_*`): settings and credentials.
- **YAML files** in `RAVN_CONFIG_DIR` (default `/config`): `teams.yaml` and `feeds.yaml`.
- **Task files** in `tasks/`, plus any extra directory you set in `RAVN_TASKS_DIR`.

Run `ravn check-config` to validate everything without starting the bot. It exits non-zero and explains the problem if anything is wrong.

## The image

GitHub Actions builds Ravn and pushes it to **`ghcr.io/hackitguys/ravn`** for `linux/amd64` and `linux/arm64`.

| Tag | Meaning |
|---|---|
| `latest` | Latest build of `main` |
| `X.Y.Z`, `X.Y` | Releases (git tags `vX.Y.Z`) |
| `sha-<short>` | A specific commit |

| Path / port | Purpose |
|---|---|
| `/data` | **Writable volume.** Holds the SQLite database (cache, intel store, results, user preferences) and log files |
| `/config` | `teams.yaml`, `feeds.yaml` (mount read-only) |
| `/run/secrets` | Docker secrets (optional, see below) |
| `8080/tcp` | REST API, MCP (`/mcp`), `/healthz`, `/readyz`, `/metrics` (when enabled) |

The container runs as a non-root user and works with a read-only root filesystem (`--read-only`, with `/tmp` as tmpfs).

```sh
docker run -d --name ravn --read-only --tmpfs /tmp \
  --env-file ravn.env \
  -v ravn-data:/data -v ./config:/config:ro \
  -p 8080:8080 \
  ghcr.io/hackitguys/ravn:latest
```

## Secrets

Every setting can come from an environment variable or from a file in `/run/secrets/`. The file is named after the variable, case-insensitively: for example `/run/secrets/ravn_virustotal_api_key`. Ravn reads these through pydantic-settings' `secrets_dir`. Secret values are redacted from all log output.

## Environment variables

### Core

| Variable | Default | Description |
|---|---|---|
| `RAVN_DATA_DIR` | `/data` | Database and log location |
| `RAVN_CONFIG_DIR` | `/config` | Location of `teams.yaml` and `feeds.yaml` |
| `RAVN_TASKS_DIR` | — | Extra task directory. Its files override built-in tasks with the same `name` |
| `RAVN_BUILTIN_TASKS_DIR` | `/app/tasks` in the image | Where the built-in task files are (rarely changed) |
| `RAVN_DEFAULT_LOCALE` | `en` | Language for users who have not chosen one and whose client locale Ravn lacks. Prepared: `en`, `nb`, `es` |
| `RAVN_DEFAULT_QUERY_TLP` | `green` | Default `tlp` of a query when the team sets none |
| `RAVN_EXTRACT_MAX_IOCS` | `20` | Maximum IoCs handled by one `extract` |
| `RAVN_TASK_TIMEOUT_SECONDS` | `15` | Overall timeout for one task |
| `RAVN_PROVIDER_TIMEOUT_SECONDS` | `10` | Default timeout per provider call |
| `RAVN_JOB_MAX_WAIT_SECONDS` | `120` | Maximum wait for long-running jobs (scans) |
| `RAVN_RESULT_RETENTION` | `24h` | How long results are kept for `export` and re-rendering |
| `RAVN_IMPORT_MAX_BYTES` | `5242880` | Maximum `/ravn import` file size (5 MiB) |
| `RAVN_IMPORT_MAX_OBJECTS` | `10000` | Maximum objects per imported file |
| `RAVN_PROVIDERS_DISABLED` | — | Comma-separated provider names to switch off even if configured |
| `RAVN_CIRCUIT_FAILURES` / `RAVN_CIRCUIT_COOLDOWN_SECONDS` | `5` / `60` | Circuit breaker threshold and cooldown |

### Interfaces

| Variable | Default | Description |
|---|---|---|
| `RAVN_DISCORD_ENABLED` | `true` | Start the Discord adapter |
| `RAVN_DISCORD_TOKEN` | — | Bot token (secret) |
| `RAVN_DISCORD_SYNC_GUILD_IDS` | — | Comma-separated guild IDs for instant command registration (development) |
| `RAVN_API_HOST` / `RAVN_API_PORT` | `0.0.0.0` / `8080` | HTTP listener |
| `RAVN_MCP_ENABLED` | `false` | Serve MCP at `/mcp`. **Not implemented yet**: setting it only logs a warning |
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

A provider is **enabled automatically when its required credentials are set**, and is otherwise reported as "not configured". GreyNoise, urlscan.io (search) and NVD also work without a key, with lower limits. Every provider also accepts these optional variables (environment only, not secrets files). `<PROVIDER>` is the provider's name from [providers.md](providers.md#names-in-task-files-implemented-in-v01) in upper case, e.g. `RAVN_ABUSECH_THREATFOX_TLP`:

- `RAVN_<PROVIDER>_TLP`: overrides its default TLP.
- `RAVN_<PROVIDER>_TIMEOUT_SECONDS`: overrides its timeout.
- `RAVN_<PROVIDER>_CACHE_TTL`: overrides its cache lifetime.

| Variable(s) | Provider |
|---|---|
| `RAVN_ABUSEIPDB_API_KEY` | AbuseIPDB |
| `RAVN_GREYNOISE_API_KEY` | GreyNoise Community |
| `RAVN_IPINFO_TOKEN`, `RAVN_IPINFO_TIER` (`lite`\|`max`, default `lite`) | ipinfo |
| `RAVN_SHODAN_API_KEY` | Shodan |
| `RAVN_CRIMINALIP_API_KEY` | CriminalIP |
| `RAVN_C99_API_KEY` | c99.nl |
| `RAVN_URLSCAN_API_KEY`, `RAVN_URLSCAN_DEFAULT_VISIBILITY` (default `private`) | urlscan.io |
| `RAVN_URLQUERY_API_KEY` | urlquery.net |
| `RAVN_VIRUSTOTAL_API_KEY`, `RAVN_VIRUSTOTAL_ALLOW_UPLOAD` (default `false`) | VirusTotal |
| `RAVN_ABUSECH_AUTH_KEY`, `RAVN_ABUSECH_MALWAREBAZAAR_TIER` (`community`\|`business`) | abuse.ch (all platforms) |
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

Sources that need no credentials are enabled by default and can be switched off with `RAVN_PROVIDERS_DISABLED`. They are: RDAP, crt.sh, CIRCL hashlookup, CISA KEV, FIRST EPSS, CIRCL Vulnerability-Lookup, ransomwhe.re, the Tor exit list and the cloud ranges.

## `teams.yaml`

Decides who can use which tasks. Access is granted per team, not per user ([ADR-0002](adr/0002-team-level-access-and-tlp.md)). Example: [config/teams.example.yaml](../config/teams.example.yaml).

```yaml
default:                      # applies to DMs and to channels that match no team
  tasks: [help, language]     # fixed in v1; cannot be widened

teams:
  - name: soc                 # shown in logs and `status`
    match:
      discord:
        guild_ids: ["111111111111111111"]       # everyone on this server…
        channel_ids: []                         # …or only these channels (more specific, wins)
      api_token_env: RAVN_TOKEN_SOC             # REST/MCP callers presenting this token are "soc"
    tasks: [ip, domain, url, hash, cve, attack, extract, export, feeds, status, help, language]
    max_tlp: amber            # results above this are withheld
    ephemeral_above_ceiling: false  # true: send withheld results privately to the requester
    default_query_tlp: green  # default `tlp` option for this team's queries
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Unique team name |
| `match.discord.guild_ids` / `channel_ids` | at least one `match` entry | Discord IDs, as strings. Threads match by their parent channel |
| `match.api_token_env` | | Name of the env var or secret holding this team's bearer token for REST and MCP |
| `tasks` | yes | Task names, or `["*"]` for all tasks |
| `max_tlp` | yes | `clear`, `green`, `amber`, `amber+strict` or `red` |
| `ephemeral_above_ceiling` | no (`false`) | See above |
| `default_query_tlp` | no | Overrides `RAVN_DEFAULT_QUERY_TLP` for this team |

**Matching:** a channel match beats a guild match, and ties go to the first team in the file.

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
| `interval` | yes | Poll interval: `30m`, `6h`, `24h`, … |
| `default_tlp` | yes | TLP for objects that carry no marking |
| `max_age` | no (`90d`) | Indicators older than this expire |
| `verify_tls` | no (`true`) | Only for self-hosted servers |

## Task files

Each task is one YAML file. Built-in tasks live in `tasks/` in the image; `RAVN_TASKS_DIR` can add or override them. Example: [tasks/enrich-ip.yaml](../tasks/enrich-ip.yaml).

```yaml
name: ip                       # subcommand name: 1–32 chars, lowercase, a–z 0–9 - _
kind: lookup                   # lookup | submit
description: "Enrich an IP address"   # English; extracted into the translation catalog
accepts: [ipv4, ipv6]          # IoC types
timeout_seconds: 15
verdict:
  strategy: worst              # worst | weighted
  # weights: {abuseipdb: 2, greynoise: 1}   # only for `weighted`
providers:
  - name: local_intel
  - name: abuseipdb
    params: {max_age_days: 90}
  - name: criminalip
    optional: true             # silently skip if not configured, instead of listing it as "not configured"
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Unique; becomes `/ravn <name>` |
| `kind` | yes | `lookup` may only call `lookup()`. `submit` may call `submit()` and is refused for queries at AMBER or higher |
| `description` | yes | English text (the gettext msgid) |
| `accepts` | yes | One or more IoC types from [architecture.md §4](architecture.md#4-data-model) |
| `timeout_seconds` | no | Overrides `RAVN_TASK_TIMEOUT_SECONDS` |
| `verdict.strategy` | no (`worst`) | How provider verdicts are combined |
| `providers[].name` | yes | A provider name from [providers.md](providers.md) |
| `providers[].params` | no | Provider-specific parameters |
| `providers[].optional` | no (`false`) | Hide this provider when it is not configured |
