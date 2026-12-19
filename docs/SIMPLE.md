# SIMPLE: Ravn in six steps

The short version of everything you need to run Ravn and ask it things. The detailed
references are [commands.md](commands.md) (endpoints), [configuration.md](configuration.md)
(variables), [bots.md](bots.md) (bot contract), [api-tokens.md](api-tokens.md) (tokens),
[deploy-kubernetes.md](deploy-kubernetes.md) (Kustomize deploy + release pipeline),
[architecture.md](architecture.md) (internals) and [adr/](adr/) (decisions).

Ravn is one HTTP service on port **8080**: a REST API under `/v1`, a bot surface under `/bot`,
an MCP endpoint at `/mcp`, and health endpoints. Everything except `/healthz`, `/readyz`,
`/health` and `/v1/bot/jwks` needs a bearer token.

---

## 1. Create the public/private key pair

Ravn signs bot tokens and webhook URLs with a central **ML-DSA-65** post-quantum key pair
(NIST FIPS 204 — ADR-0027). Create one PEM private key:

```sh
# with OpenSSL 3.5+:
openssl genpkey -algorithm ML-DSA-65 -out bot_signing_key.pem

# or with the project's own toolchain (works everywhere Ravn runs):
uv run python -c "
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives import serialization
k = mldsa.MLDSA65PrivateKey.generate()
open('bot_signing_key.pem', 'w').write(k.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()).decode())
"
chmod 600 bot_signing_key.pem
```

The **public** key is derived automatically and served at `GET /v1/bot/jwks` — you never
handle it. If you set neither the env var nor a secret file, Ravn generates and persists a key
under `RAVN_DATA_DIR/bot_signing_key.pem` on first start (fine for a local pod; set the key
explicitly anywhere the service is exposed). To rotate: create a new key, set it, re-issue the
bot credentials (`POST /v1/bot/tokens`, `POST /v1/bot/webhooks`).

## 2. Set the .env variables

Copy the template and fill in the secrets (never commit the real `.env`):

```sh
cp env.example .env
openssl rand -hex 32   # run a few times to make the secrets below
```

```dotenv
RAVN_DATA_DIR=/data
RAVN_API_HOST=0.0.0.0
RAVN_API_PORT=8080
RAVN_API_TOKEN=<openssl rand -hex 32>            # bootstrap bearer token
RAVN_ADMIN_SECRET=<openssl rand -hex 32>       # issues/revokes tokens and bot credentials
RAVN_CALLBACK_MASTER_SECRET=<openssl rand -hex 32>  # signs per-call callback deliveries
# RAVN_BOT_SIGNING_KEY=                         # PEM from step 1; blank = auto-generate in /data
# RAVN_REDIS_URL=redis://redis:6379/0          # optional; compose sets this for you
RAVN_LOG_LEVEL=NOTICE

# Provider API keys (ADR-0028) — Ravn holds these and performs the service queries for you:
# RAVN_ABUSEIPDB_API_KEY=
# RAVN_IPINFO_TOKEN=
# RAVN_SHODAN_API_KEY=
# RAVN_CRIMINALIP_API_KEY=
# RAVN_C99_API_KEY=
# RAVN_URLSCAN_API_KEY=
# RAVN_URLQUERY_API_KEY=
# RAVN_VIRUSTOTAL_API_KEY=
# RAVN_ABUSECH_AUTH_KEY=             # abusech (ThreatFox) + malwarebazaar
# RAVN_MALPEDIA_API_KEY=
# RAVN_NVD_API_KEY=
# RAVN_VULNCHECK_API_KEY=
# RAVN_GITHUB_TOKEN=                 # GitHub Advisory Database
# RAVN_DEPENDENCYTRACK_URL=          # self-hosted DependencyTrack base URL
# RAVN_DEPENDENCYTRACK_API_KEY=
# RAVN_OTX_API_KEY=
# RAVN_HIBP_API_KEY=
```

Ravn ships one provider file per service above in `providers/`, plus three keyless domain
checkers that need no key at all: `certsh` (crt.sh), `caa` (CAA records via DNS-over-HTTPS) and
`ctlogs` (Cert Spotter CT logs). MISP, FreshRSS, CIRCL and Mnemonic are removed as providers
(future providers — see TODO.md). A provider without its key answers `not_configured`; every
answer carries the per-provider `entries[]`. Add your own service by copying
`providers/example.yaml` — see [configuration.md](configuration.md).

Every `RAVN_*` variable can instead be a Docker secret file in `/run/secrets/` named like the
variable in lowercase (e.g. `/run/secrets/ravn_admin_secret`) — that is how you pass the PEM
key without putting it in an env var (on Kubernetes, mount it at that path). A blank value
means unset. Full reference: [configuration.md](configuration.md). Validate without starting:
`uv run ravn --check` (from a checkout) or `docker compose run --rm ravn --check`.

## 3. Perform a query manually

```sh
# the service is up:
curl -s localhost:8080/healthz          # {"status":"ok"}

# mint a signed bot token with the admin secret (token is shown once):
BOT_TOKEN=$(curl -s -X POST localhost:8080/v1/bot/tokens \
  -H "Authorization: Bearer $RAVN_ADMIN_SECRET" -H 'Content-Type: application/json' \
  -d '{"description": "manual-test", "days": 30}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

# one question, answered synchronously with the provider verdicts in entries[]
# (repeat values come from the lookup cache):
curl -s -X POST localhost:8080/v1/lookup/ip \
  -H "Authorization: Bearer $BOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"value": "8.8.8.8"}'

# the same via the bot shortcuts:
curl -s -X POST localhost:8080/bot/hash \
  -H "Authorization: Bearer $BOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"value": "d41d8cd98f00b204e9800998ecf8427e"}'

# breach + infoleak (pastes) search for an email address, via HIBP held centrally:
curl -s -X POST localhost:8080/v1/lookup/email \
  -H "Authorization: Bearer $BOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"value": "user@example.com"}'

# a block of text becomes a task. With a callback_url: 202 now, signed results on the callback URL.
# Without one (or blank): the connection is held and the finished task answered with 200:
curl -s -X POST localhost:8080/v1/tasks \
  -H "Authorization: Bearer $BOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"text": "8.8.8.8 example.com", "callback_url": "https://bot.example.com/hook"}'

# a webhook credential answers without any header (the URL is the credential):
curl -s -X POST localhost:8080/bot/hook/<id>.<sig> \
  -H 'Content-Type: application/json' -d '{"lookup": "ip", "value": "8.8.8.8"}'
```

Callback deliveries carry `X-Ravn-Timestamp` and `X-Ravn-Signature: v1=…`; verify before reading
(reference verifier: `ravn.core.callbacks.verify_signature`, contract in [bots.md](bots.md)).

## 4. Connect OpenClaw to the MCP endpoint

Ravn speaks MCP over **Streamable HTTP** at `/mcp` (the 2026-07-28 MCP spec has no WebSocket
transport — ADR-0025), one tool per lookup function (`lookup_ip`, `lookup_domain`, `lookup_url`,
`lookup_hash`, `lookup_vulnerability`, `lookup_email`). In the OpenClaw gateway config (`~/.openclaw/openclaw.json`),
remote servers live under the nested `mcp.servers` key; set `transport` explicitly
(`streamable-http`, not the legacy default `sse`):

```json
{
  "mcp": {
    "servers": {
      "ravn": {
        "url": "http://ravn.openclaw.svc.cluster.local:8080/mcp",
        "transport": "streamable-http",
        "headers": { "Authorization": "Bearer ${RAVN_MCP_TOKEN}" }
      }
    }
  }
}
```

The URL is the in-cluster Service DNS of the pod from step 5. `${RAVN_MCP_TOKEN}` is expanded
from the environment — use a bot token from step 3 (or the bootstrap `RAVN_API_TOKEN`).
Equivalent CLI: `openclaw mcp add ravn --url http://ravn:8080/mcp --transport streamable-http`
(stop the gateway first, per the OpenClaw registry docs), then restart the gateway. After
that the agent sees the `lookup_*` tools; several tool calls at once are each handled
concurrently.

## 5. Deploy the service

**On the openclaw cluster — Kustomize, loading the prebuilt CI image by digest** (full guide:
[deploy-kubernetes.md](deploy-kubernetes.md)):

```sh
cp deploy/kustomize/base/ravn-secrets.env.example deploy/kustomize/base/ravn-secrets.env
$EDITOR deploy/kustomize/base/ravn-secrets.env             # secrets from step 2
scripts/pin-image-digest.sh sha256:<digest-from-CI-release>   # pin the release (ADR-0021)
kustomize build deploy/kustomize/overlays/openclaw | kubectl apply -f -
kubectl -n openclaw rollout status deploy/ravn
kubectl -n openclaw logs deploy/ravn     # stdout: NOTICE+, stderr: WARNING+ (ADR-0025)
```

The manifests live in `deploy/kustomize/` (base + `openclaw` overlay: namespace, digest pin,
PVC for `/data`). The Service answers at `http://ravn.openclaw.svc.cluster.local:8080` — the
host for the OpenClaw MCP config in step 4.

**Single host (docker compose, bundled Redis for the event log):**

```sh
cp env.example .env          # fill in the secrets from step 2
docker compose run --rm ravn --check   # validate first
docker compose up -d --build             # build from the Dockerfile and start, or:
docker compose up -d                      # run the published image
docker logs -f ravn
```

**Plain docker, image by digest:**

```sh
docker run -d --name ravn --read-only --tmpfs /tmp \
  --env-file .env -e RAVN_REDIS_URL=redis://your-redis:6379/0 \
  -v ravn-data:/data -p 8080:8080 \
  ghcr.io/hackitguys/ravn@sha256:<digest>
```

The container is non-root with a read-only root filesystem; only `/data` is writable.

## 6. CI/CD pipeline

`.github/workflows/build.yml` runs on pushes to `main`, `v*` tags and pull requests (standard
Actions syntax, so Forgejo Actions runs it too). The **release artifact is the docker image**,
published by digest:

1. **`test`** — `uv sync --frozen`, `ruff check`, `ruff format --check`, `mypy --strict`,
   `pytest` (+ e2e), `ravn --check` with CI dummy secrets.
2. **`image`** (after tests; registry steps on non-PR only) — multi-arch
   `linux/amd64,linux/arm64` build to `ghcr.io/hackitguys/ravn` (tags `latest`/semver/`sha-…`),
   SBOM + provenance attestations, trivy scan (fails on HIGH/CRITICAL with a known fix,
   per `trivy.yaml`), SBOM artifact with a
   `pkg:pypi/…`-per-component assertion (ADR-0021), keyless cosign signature (GitHub only),
   and a smoke test running `ravn --check` inside the built image.
3. **`release`** (when a `v*` tag is **merged into main**) — a GitHub Release whose body carries
   `ghcr.io/hackitguys/ravn@sha256:<digest>`; pin that digest in the kustomize overlay with
   `scripts/pin-image-digest.sh` (step 5).

`main` is protected: no direct pushes, PRs only. The release is therefore triggered by the
merge of a tagged version into main — the `release` job runs on `main` pushes and picks the
newest `v*` tag reachable from HEAD (`git tag --merged HEAD`); tag pushes alone build the
image but do not publish a release.

Locally: `scripts/build-image.sh` builds the same image (`--push` for multi-arch).
Renovate (`renovate.json`) and Dependabot keep the Actions and base-image tags current.
