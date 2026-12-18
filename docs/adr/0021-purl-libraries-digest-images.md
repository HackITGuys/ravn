# ADR-0021: PURL-named libraries, digest-pinned images

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

ADR-0003 set the SDK policy and `docs/architecture.md` §12 claimed "images pinned by digest", but the Dockerfile used floating minor tags (`python:3.14-alpine`, `ghcr.io/astral-sh/uv:0.13`). Supply-chain identity needs one unambiguous name per artifact: libraries and images must be addressable by a standard identifier, not by a mutable tag.

[PURL](https://github.com/package-url/purl-spec) (package URL) is that identifier for libraries: `pkg:pypi/httpx@0.29.0`. For container images the equivalent is the OCI digest reference: `ghcr.io/hackitguys/ravn@sha256:…`.

## Decision

1. **Every third-party library is identified by its PURL.** `uv.lock` already records each package's name and version; the SBOM the CI attaches to every built image (CycloneDX/SPDX via buildx `sbom: true`, scanned with trivy) carries the PURL of every component. CI additionally verifies the pushed image's SBOM attestation contains `pkg:pypi/` entries, so a build without PURL-named components fails.
2. **Every container image is consumed by digest in production.** Releases are pulled as `ghcr.io/hackitguys/ravn@sha256:<digest>` (the digest is printed by CI and recorded in the release). The Dockerfile keeps minor-pinned tags so Dependabot can update the base images weekly; the digest is the identity, the tag is only how the base gets built.
3. **The SBOM is the component inventory of record.** Vulnerability scanning (trivy) and the PURL check both run against the pushed digest, so what is scanned is exactly what runs.

## Consequences

- Removing the provider/feed/subscriber stack (ADR-0022) also removed the vendor SDKs (`stix2`, `taxii2-client`, `shodan`, `vt-py`, `ipinfo`, `OTXv2`, `paho-mqtt`, `aiolimiter`, `requests`), so the lock — and therefore the SBOM — is much smaller; the PURL rule keeps it auditable as it grows again.
- `compose.yaml` keeps the `latest` tag for local convenience and documents the digest form for production.
- Dependabot still owns tag freshness; digest recording happens in CI, so no one has to hand-edit digests.
