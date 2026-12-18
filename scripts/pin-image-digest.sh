#!/usr/bin/env bash
# Pin the released Ravn image digest into a kustomize overlay (ADR-0021: deploy by digest).
#
#   scripts/pin-image-digest.sh sha256:<digest>            # the openclaw overlay
#   scripts/pin-image-digest.sh sha256:<digest> <dir>      # another overlay
#
# The digest comes from the CI release (the GitHub release of the v* tag, or
# `ghcr` package page / `docker buildx imagetools inspect ghcr.io/hackitguys/ravn:<tag>`).
set -euo pipefail

DIGEST="${1:?usage: pin-image-digest.sh sha256:<digest> [overlay-dir]}"
OVERLAY="${2:-$(dirname "$0")/../deploy/kustomize/overlays/openclaw}"

case "$DIGEST" in
  sha256:[0-9a-f]{64}) ;;
  *) echo "expected sha256:<64 hex chars>, got: $DIGEST" >&2; exit 2 ;;
esac

cd "$OVERLAY"
kustomize edit set image "ghcr.io/hackitguys/ravn@${DIGEST}"
echo "pinned ghcr.io/hackitguys/ravn@${DIGEST} in $OVERLAY/kustomization.yaml"
