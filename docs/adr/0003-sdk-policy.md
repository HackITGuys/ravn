# ADR-0003: SDK policy for sources and platforms

- **Status:** Accepted
- **Date:** 2026-10-31

## Context

Ravn integrates with about 35 sources and several chat platforms. Vendor SDKs can save work, but they can also be proprietary, unmaintained, synchronous, or pull in large dependency trees. Each dependency adds supply-chain risk, and Ravn is a security tool. The project must also stay maintainable by humans, without AI tools ("outlive its tools" principle).

## Decision

- **An SDK may be used only if it is:**
  1. open source (OSI-approved licence) or explicitly free to use
  2. actively maintained
  3. installable as a wheel
- **Every SDK is wrapped behind the `BaseProvider` interface** (or an adapter). Nothing outside that module imports it.
- **Synchronous SDKs** are called through `asyncio.to_thread`.
- **If no SDK meets the bar,** write a thin client of our own on the shared `httpx` client. Most sources are simple REST APIs, so this is often less code than adapting an SDK.
- **The client used and its licence are recorded** for every provider in [providers.md](../providers.md). Unverified licences are marked TODO and must be checked before the provider is merged.

## Consequences

- Every provider gets the same timeouts, rate limiting, retries, SSRF guard and caching, whether or not it uses an SDK. All of these come from `BaseProvider`.
- Swapping an SDK for an `httpx` client (or the other way round) never affects the rest of the code.
- Licences must be checked when adding a provider. The `add-provider` procedure includes this step.
