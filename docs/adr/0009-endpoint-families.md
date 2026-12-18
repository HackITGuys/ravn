# ADR-0009: Three endpoint families — lookups, scans and tasks

- **Status:** Accepted
- **Date:** 2026-12-11
- **Amends:** [ADR-0008](0008-remove-chat-interfaces.md) (the endpoint list it left in place)
- **Does not change:** [ADR-0006](0006-open-access.md) (no access control, no TLP ceiling)

## Context

The v0.1 surface called everything a *task*: `tasks/*.yaml` held the definitions, `POST /v1/tasks/{task}` ran one, `GET /v1/tasks/{task}` described one, and `TaskResult` was the answer. The word covered three different things — a definition, an invocation, and the document that came back — so a sentence like "run the task" needed the reader to work out which of the three it meant.

The definitions themselves had drifted the same way. `c99` was a task file that existed only because its sources are credit-metered, not because asking c99 is a different question from asking about an IP address. `misp` and `attack` were task files that searched one tool; neither is a question about an indicator, they are sources that other questions ask. And `cve` named the identifier rather than the question, so a KB number, a GHSA ID or an advisory URL had nowhere to go.

The API also had no way to run more than one indicator at a time except `POST /v1/extract`, which was synchronous and therefore bounded by the slowest source: a block of text with twenty indicators held the request open for as long as twenty lookups take, and a client that timed out lost every result.

## Decision

1. **A *lookup function* answers one question about one indicator**, and it is one endpoint: `POST /v1/lookup/{function}`. The shipped functions are `ip`, `domain`, `url`, `hash` and `vulnerability`. `GET /v1/lookups` lists them and `GET /v1/lookup/{function}` returns one definition.
2. **A *scan* is a function that may submit the indicator to a source.** It is `POST /v1/scan/{function}` and it shares its name with a lookup function, whose sources it inherits. It runs that lookup first and only submits when no source had a report, so a URL that is already known costs nothing extra. Only `url` has a scan today.
3. **Definitions keep their place on disk**: `lookups/*.yaml`, `RAVN_LOOKUPS_DIR`, `LookupDef`. The internal names follow — `LOOKUP`, `LookupResult.lookup`, `ravn_lookup_runs_total` — so that *task* means exactly one thing from here on.
4. **c99 is not a function.** Its eight sources are `ip` and `domain` sources. `misp` and `attack` are sources too, and their task files are deleted; MISP is already asked by every function and ATT&CK is a feed, not a question.
5. **The vulnerability function takes CVE and KB identifiers.** `IoCType.KB` recognises `KB` followed by five to eight digits. More identifier families get their own type when a source can answer them; a GHSA ID is not a CVE and will not be parsed as one.
6. **`/lookup/ip` takes CIDR blocks and ranges.** One request expands to at most `RAVN_CIDR_MAX_ADDRESSES` addresses (default 16) and returns one result per address. A block larger than the cap is a 422, never a partial answer, and the guard runs before anything is materialised so an IPv6 /64 cannot be enumerated.
7. **An unknown function is a 404 and a refused question is a 403.** The path named a resource that does not exist, so 404 is the honest code; only OPSEC refusals stay 403.
8. **`POST /v1/extract` becomes `POST /v1/tasks`.** Bulk work is asynchronous and returns an id at once — see [ADR-0010](0010-async-tasks-and-subscribers.md). The text-to-function mapping stays best effort: an indicator no function accepts is reported as unsupported instead of failing the request.

## Consequences

- **Breaking change, deliberately.** `POST /v1/tasks/{task}`, `GET /v1/tasks/{task}` and `POST /v1/extract` are gone. There is no compatibility shim: the project is v0.1 and has no outside consumers, and a shim would keep the ambiguous name alive, which is the thing being fixed.
- **`POST /v1/lookup/{function}` returns a list envelope** (`{lookup, kind, targets, results[]}`) even when `targets` is 1, because `/lookup/ip` returns several. A caller that wants one result reads `results[0]`.
- **`cve` is now `vulnerability`**, so anything that referenced the old name — docs, dashboards, saved requests — needs updating. `GET /v1/lookups` is how a client should discover the current names.
- **`RAVN_TASKS_DIR` becomes `RAVN_LOOKUPS_DIR`, and `tasks/` becomes `lookups/`.** An operator who set the old variable gets the built-in directory silently; `ravn --check` reports the functions it actually loaded, which is the way to notice.
- **c99 costs credits on every ip and domain lookup.** Folding it in was requested and is honest — it is a source that answers about IP addresses — but an operator without a c99 budget should disable it: `RAVN_PROVIDERS_DISABLED=c99_subdomains,c99_whois,c99_host2ip,c99_ip2domains,c99_ip_reputation,c99_tor,c99_waf,c99_phone`.
- **`url` no longer scans by accident.** A caller that wants a scan says so by using `/scan/url`; `/lookup/url` only reads existing reports. Submit providers are refused at query TLP AMBER or higher, as before.
- **KB lookups answer nothing today.** No source accepts `kb` until the MSRC provider exists, so `/lookup/vulnerability` with a KB reports every source as unable to answer. The type is accepted on purpose: an honest empty answer is better than a 422 that says the identifier is wrong.
- **The scan of a function inherits its lookup's sources, and validation enforces it.** A scan file that lists its own `providers` is rejected at load time, so there is one place to change which sources answer a URL.
- **Requirements:** FR-IF-03 is rewritten for the three families, FR-ENG-07 for asynchronous tasks. New: FR-IOC-06 (CIDR and range targets), FR-IOC-07 (KB identifiers), FR-TLP-08 (scans at AMBER and above), FR-IF-08 (the three families are distinct), FR-ENG-11 (asynchronous tasks) and FR-ENG-12 (subscriber publication).
