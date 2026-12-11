# ADR-0003: SDK policy for sources and platforms

- **Status:** Accepted
- **Date:** 2026-10-31
- **Revised:** 2026-12-11 — import cost added as a criterion, first providers converted

## Context

Ravn integrates with about 35 sources and several chat platforms. Vendor SDKs can save work, but they can also be proprietary, unmaintained, synchronous, or pull in large dependency trees. Each dependency adds supply-chain risk, and Ravn is a security tool. The project must also stay maintainable by humans, without AI tools ("outlive its tools" principle).

## Decision

- **An SDK may be used only if it is:**
  1. open source (OSI-approved licence) or explicitly free to use
  2. actively maintained
  3. installable as a wheel
  4. cheap to import — under a second when the module is loaded, measured on this machine
- **An SDK is used when it meets the bar.** Hand-writing a client that duplicates one is not the default; it has to be justified by something the SDK cannot do.
- **Every SDK is wrapped behind the `BaseProvider` interface** (or an adapter). Nothing outside that module imports it.
- **Synchronous SDKs** are called through `self.sdk_call(...)`, which runs them in a worker thread. Asynchronous SDKs go through `self.sdk_await(...)`. Both take Ravn's rate limiter first.
- **If no SDK meets the bar,** write a thin client of our own on the shared `httpx` client.
- **The client used and its licence are recorded** for every provider in [providers.md](../providers.md). Unverified licences are marked TODO and must be checked before the provider is merged.

## What each provider uses today

| Provider | Client | Licence | Why |
|---|---|---|---|
| virustotal | `vt-py` | Apache-2.0 | Official, asynchronous, exposes the object model |
| ipinfo | `ipinfo` | Apache-2.0 | Official, has an async handler and bogon detection |
| shodan | `shodan` | MIT | Official. Synchronous, and published as an sdist only; the exception to criterion 3, recorded here |
| otx | `OTXv2` | Apache-2.0 | Official, typed errors, retries on 429/5xx |
| vulncheck | `httpx` | — | The official `vulncheck-sdk` takes **8.3 s** to import for a single endpoint: criterion 4 fails |
| misp | `httpx` | — | `PyMISP` (BSD-2-Clause) is official, but the intel store also speaks MISP; converting both is a change of its own ([ADR-0005](0005-misp-over-rest.md)) |
| nvd, epss, cisa_kev, abuse.ch, urlscan, c99 | `httpx` | — | No vendor SDK. `nvdlib` is third-party and larger than the client it would replace |

Import cost measured on 2026-12-11 (Windows, Python 3.15, cold): `vt-py` 0.40 s, `ipinfo` 0.51 s, `shodan` 0.24 s, `OTXv2` 0.27 s, `vulncheck-sdk` **8.30 s**.

## Consequences

- Every provider gets the same rate limiting, caching, circuit breaker and timeout reporting, whether or not it uses an SDK. All of these come from `BaseProvider`.
- **An SDK call bypasses the SSRF allowlist** (`ProviderHTTP`), because the SDK does its own transport. This is acceptable only because SDKs call fixed vendor endpoints, built from their own constants. A provider that puts an indicator into a URL it fetched by itself is not allowed near an SDK.
- The wall-clock timeout still applies, but a synchronous SDK that ignores its own timeout can leave a worker thread running after the request has answered. `vt-py` and `ipinfo` take a timeout; `shodan` and `OTXv2` do not, so their timeouts are advisory: an abandoned thread finishes on its own.
- A synchronous SDK call costs a thread hop, and `shodan`'s SDK sleeps internally when it thinks it is being rate-limited. Ravn sets `api_rate_limit = 0` on it so the two limiters do not stack.
- Swapping an SDK for an `httpx` client (or the other way round) never affects the rest of the code. Tests substitute a fake SDK client at `provider._sdk`, so the failure matrix (auth, timeout, malformed payload) still runs for every source.
- Licences must be checked when adding a provider. The `add-provider` procedure includes this step.
