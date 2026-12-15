---
name: add-provider
description: Add a new threat-intelligence source (provider) to Ravn end to end. Covers researching the API (auth, rate limits, IoC types, lookup vs submit, cost, TLP, SDK licence), the docs/providers.md row, the provider module from the template, settings and env.example, rate limits and cache TTL, sanitised fixtures and tests, English strings, and the quality gates. Use when asked to add, integrate or support a new CTI source, API, feed or lookup service.
---

# Add a provider to Ravn

A *provider* is one source Ravn can ask about an indicator. The design is in `docs/architecture.md` §5, and the rules are in `CLAUDE.md` and `docs/adr/0003-sdk-policy.md`.

This procedure is written so that a human can follow it without AI help.

**You need:** the provider's name and its API documentation URL. If either is missing, ask for it.

## 1. Research the API

Fill in every field below before writing code. Take values from the vendor's documentation. If you cannot confirm a value, write `TODO: verify` instead of guessing.

| Field | Question |
|---|---|
| `name` | Short, lowercase, `a-z0-9_`, e.g. `abuseipdb`. It becomes the module name, the name used in task files and the `RAVN_<NAME>_*` settings |
| Capabilities | What does the source tell us? |
| IoC types | Which of: ipv4, ipv6, domain, url, md5, sha1, sha256, sha512, email, cve, asn, btc, attack, text |
| Mode | Lookup only, or also submit (scan, upload, report, add)? Submit → a separate `submit()` method and a `kind: scan` lookup file |
| `discloses_query` | Does the source make what we ask **public**? Examples: public scans, public "recent searches" lists |
| `about` / `score_meaning` | One line for LLM agents: what this source looks up, and what its `score` means (shown in the MCP agent dataset, ADR-0019) |
| Auth | None, API key (header name), token, basic auth, or account approval needed? |
| Cost | Free, free tier, or paid. Note any tiers (they become a `RAVN_<NAME>_TIER` setting) |
| Rate limit | Per second, minute and day. Monthly credits |
| Default TLP | CLEAR for public OSINT. GREEN/AMBER if the licence restricts redistribution. AMBER or higher for internal systems or personal data. See `docs/architecture.md` §9 |
| Client | Is there an SDK that is **open source or free to use, maintained and installable as a wheel**? Record it with its licence. Otherwise use `httpx` (ADR-0003). Prefer `httpx` when the API is simple |
| Base URL(s) | Exact HTTPS prefixes. They become the `base_urls` allowlist (SSRF guard) |
| Cache TTL | How fast the data changes, e.g. reputation 6 h, registration data 24 h, CT logs 24 h |
| Phase | 1 (v1), 2 (v1.x) or 3 (later) |

## 2. Add the row to `docs/providers.md`

Add the row to the right category table, keeping its column order:

> Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs

If the source was listed under "Candidates", move it.

## 3. Write the provider module

1. Copy [provider_template.py](provider_template.py) to `src/ravn/providers/<name>.py`.
2. Replace every `Example`/`example` and every `TODO`.
3. **Model only the response fields you use** with a Pydantic model (`extra="ignore"`).
4. **Map the response onto a `Finding`:**
   - Map to a `Verdict`, with clear thresholds written as module constants.
   - Optionally a `score` from 0 to 100, where higher means more malicious.
   - **`facts`:** each label is a plain English string; each value is source data, which is untrusted.
   - **`links`:** only to the provider's own web UI.
5. **Rules:**
   - Percent-encode IoC values in URL paths: `quote(ioc.value, safe="")`.
   - Never put the API key in a URL query string if a header is supported.
   - `lookup()` must not change anything at the source.
   - Let HTTP errors raise; `BaseProvider.run_lookup()` turns them into error findings.
   - Use the helpers: `self.secret(setting)` for keys (headers, never the URL), `fact(label, value)` for facts (empty values are dropped), and `flag(label, bool)` for yes/no facts.
   - If you use a synchronous SDK, call it with `await asyncio.to_thread(...)`.
6. **Register the provider** in the registry (`src/ravn/providers/__init__.py`, the `PROVIDERS` mapping).

## 4. Settings

1. Add the fields to `src/ravn/config.py`:
   - `<name>_api_key: SecretStr | None = None` (or whatever the source needs), plus tier/visibility/allow flags if relevant.
   - Secret fields must be `SecretStr`.
2. Add the same variables to `env.example`, in the right phase section.
3. Add them to the provider table in `docs/configuration.md`. If the source needs no credentials, add it to the "enabled by default" list instead.

## 5. Tests and fixtures

1. **Record one response per case** by hand with your own key (e.g. `curl`), outside the repository, then sanitise it:
   - Remove keys, account IDs, emails and personal data.
   - Replace real indicators with documentation values (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, `example.com`).
   - Trim the response to the fields you use plus a few neighbouring ones.
2. **Save the cases** as `tests/providers/fixtures/<name>/<case>.json`, for example `malicious.json` and `low.json`. Add a `_comment` field that says where the response came from.
3. Copy [test_template.py](test_template.py) to `tests/providers/test_<name>.py` and adapt it. Keep the plain `@respx.mock` decorator: routes go on respx's global router.
   Also add the provider to `HTTP_CASES` in `tests/providers/test_providers.py`. That runs it through the shared failure-mode tests, and `test_every_http_provider_is_covered` fails until you do. The test-engineer agent's checklist in `.claude/agents/test-engineer.md` lists every failure mode to cover.

## 6. Strings

- Every label and message the provider writes is plain English. There is no translation layer
  any more (ADR-0008): the API returns strings as they are.
- Source data is never reworded or normalised into Ravn's own vocabulary.

## 7. Wire it into tasks

- Add the provider to the relevant `tasks/*.yaml` files. Use `optional: true` for phase-2 or paid sources.
- Update the matching rows in `docs/commands.md`.
- For a new kind of query, follow the **add-lookup** skill instead.

## 8. Quality gates

```sh
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest tests/providers/test_<name>.py -q
uv run ravn check-config
```

## Done when

- [ ] The `docs/providers.md` row is complete, with any `TODO: verify` left visible, and the client licence is recorded.
- [ ] The module follows the template, with `base_urls`, `rate_limit`, `cache_ttl`, `default_tlp`, `discloses_query` and `about`/`score_meaning` set.
- [ ] The settings are `SecretStr` and listed in `env.example` and `docs/configuration.md`.
- [ ] The fixtures are sanitised, and the tests cover ok, not found, 401, 429, 5xx, timeout, malformed and not configured.
- [ ] The strings are extracted, and the tasks and `docs/commands.md` are updated.
- [ ] ruff, mypy and pytest pass.
