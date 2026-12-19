# Deploying Ravn on Kubernetes with Kustomize

Ravn ships as one prebuilt multi-arch image on GHCR (`ghcr.io/hackitguys/ravn`), built and
signed by CI (see [the CI/CD pipeline](#cicd-release-pipeline) below). This repo carries a
Kustomize layout under `deploy/kustomize/` that loads exactly that image — deploy **by digest**
(ADR-0021), never by a mutable tag in production.

## Layout

```
deploy/kustomize/
  base/
    kustomization.yaml        # resources + image (tag `latest` placeholder) + configMap/secret generators
    deployment.yaml           # non-root, read-only rootfs, probes, /data + /tmp volumes
    service.yaml              # ClusterIP :8080
    ravn-secrets.env.example  # template for the secrets (gitignored copy: ravn-secrets.env)
  overlays/
    openclaw/
      kustomization.yaml      # namespace openclaw + image pinned by digest + PVC patch
      pvc.yaml                # 1 Gi PVC for /data (SQLite + signing key)
```

## Deploy

```sh
# 1. Secrets: copy the template (gitignored) and fill it in
cp deploy/kustomize/base/ravn-secrets.env.example deploy/kustomize/base/ravn-secrets.env
$EDITOR deploy/kustomize/base/ravn-secrets.env     # openssl rand -hex 32 for each secret

# 2. Pin the released image digest (from the CI GitHub release of the v* tag):
scripts/pin-image-digest.sh sha256:<digest>

# 3. Render and check, then apply:
kustomize build deploy/kustomize/overlays/openclaw | kubectl apply -f -
# or dry-run first:
kustomize build deploy/kustomize/overlays/openclaw | kubectl diff -f - || true

kubectl -n openclaw rollout status deploy/ravn
kubectl -n openclaw logs deploy/ravn        # stdout: NOTICE and below, stderr: WARNING+ (ADR-0025)
```

The Service is `http://ravn.openclaw.svc.cluster.local:8080` in-cluster — that is the URL
for the [OpenClaw MCP config](SIMPLE.md#4-connect-openclaw-to-the-mcp-endpoint) and for bots.

Notes:

- The container runs as uid/gid 10001, non-root, read-only root filesystem; only `/data`
  (PVC in the overlay) and a tmpfs `/tmp` are writable. The signing key, when
  `RAVN_BOT_SIGNING_KEY` is unset, is generated once into `/data` — the PVC keeps it stable
  across restarts.
- Non-secret settings come from the `ravn-config` ConfigMap; secrets from the `ravn-secrets`
  Secret (env-file generated). To supply the ML-DSA-65 key as a file instead of an env var,
  mount it at `/run/secrets/ravn_bot_signing_key` (Docker-secret convention, ADR-0026/0027).
- Change the namespace or image digest per environment with your own overlay that references
  `../../base`.

## CI/CD release pipeline

**Git flow (branch protection):** `main` is protected — no creations, no deletions, no force
pushes, pull request required before merging. New branches may only be created as `feature/*`.
So: work on `feature/<name>`, open a PR, and when the change is a release, tag it `vX.Y.Z`
(`git tag -a vX.Y.Z`) and merge the PR — the main-push pipeline then publishes the GitHub
Release for that tag (see below). Tags are the only release trigger; nothing is pushed to
`main` directly.

`.github/workflows/build.yml` runs on pushes to `main`, `v*` tags and pull requests (standard
Actions syntax, so Forgejo Actions runs it too):

1. **`test`** — `uv sync --frozen`, `ruff check`, `ruff format --check`, `mypy --strict`,
   `pytest` (no network) plus the e2e tests, and `ravn --check` with CI dummy secrets.
2. **`image`** (after `test`; pushes only on non-PR) — multi-arch `linux/amd64,linux/arm64`
   build via QEMU/buildx to `ghcr.io/hackitguys/ravn` with tags `latest` / semver / `sha-<short>`,
   SBOM + provenance attestations, trivy scan (fails on HIGH/CRITICAL with a known fix,
   per `trivy.yaml`), CycloneDX SBOM artifact
   asserted to name every component `pkg:pypi/…` (ADR-0021), keyless cosign signature
   (GitHub only), and a smoke test: `docker run … <image@digest> --check`.
3. **`release`** (when a `v*` tag is **merged into `main`**) — publishes a GitHub Release whose
   body carries the image digest: `ghcr.io/hackitguys/ravn@sha256:<digest>`. That digest is the
   release artifact to pin with `scripts/pin-image-digest.sh`. `main` is protected (PRs only,
   no direct pushes), so the release fires on the main push that brings the tag in — the job
   picks the newest `v*` tag reachable from HEAD (`git tag --merged HEAD`); tag pushes alone
   build and scan the image but do not publish a release.

Locally: `scripts/build-image.sh` builds the same image; `docker compose up -d --build` runs
it single-host with a bundled Redis ([docker-compose.yaml](../docker-compose.yaml)).
