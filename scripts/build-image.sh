#!/usr/bin/env bash
# Build the Ravn container image locally (docs/configuration.md#the-image).
#
#   scripts/build-image.sh                          # linux/amd64, loaded into docker
#   scripts/build-image.sh --platform linux/arm64   # cross-build, loaded via qemu
#   scripts/build-image.sh --push                   # multi-arch push to GHCR (needs login)
#   scripts/build-image.sh --tag v0.1.0              # extra tag besides the git-derived one
#
# CI (.github/workflows/build.yml) does the same for linux/amd64,linux/arm64 with SBOM
# attestations and a keyless signature; this script is for local builds and testing.
set -euo pipefail

cd "$(dirname "$0")/.."

IMAGE="${IMAGE:-ghcr.io/hackitguys/ravn}"
PLATFORMS="linux/amd64"
PUSH=0
EXTRA_TAG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --push) PUSH=1 ;;
    --platform) PLATFORMS="$2"; shift ;;
    --tag) EXTRA_TAG="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

TAG="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
ARGS=(--platform "$PLATFORMS" --tag "$IMAGE:$TAG" --tag "$IMAGE:latest")
[ -n "$EXTRA_TAG" ] && ARGS+=(--tag "$IMAGE:$EXTRA_TAG")

if [ "$PUSH" -eq 1 ]; then
  ARGS+=(--push)
elif [[ "$PLATFORMS" == *","* ]]; then
  # A multi-arch manifest cannot be loaded into the local daemon; push it instead.
  echo "multi-platform build without --push: adding --push" >&2
  ARGS+=(--push)
else
  ARGS+=(--load)
  # buildx needs a builder that can do the platform; the default docker driver can
  # only build the native platform and cannot --load foreign arches.
  if [ "$PLATFORMS" != "linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" ]; then
    docker buildx create --name ravn-builder --use >/dev/null
  fi
fi

echo "building $IMAGE:$TAG for $PLATFORMS"
docker buildx build "${ARGS[@]}" .
echo "done: $IMAGE:$TAG"
