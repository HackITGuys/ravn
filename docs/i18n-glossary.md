# i18n glossary

Rules for translating Ravn's own texts. **Data returned by sources is never translated** ([architecture.md §11](architecture.md#11-rendering-and-i18n)).

Locales:

| Code | Language | Status |
|---|---|---|
| `en` | English | Source language, complete |
| `nb` | Norwegian Bokmål | Catalog prepared, not yet translated |
| `es` | Spanish | Catalog prepared, not yet translated |

Catalogs live in `src/ravn/i18n/locales/<code>/LC_MESSAGES/messages.po`.

## Never translate

Keep these exactly as written, in every language:

| Term | Why |
|---|---|
| Ravn | Product name |
| `/ravn` and all task and option names in code font (`ip`, `hash`, `tlp`, …) | Command syntax. Localised command *names* are a separate Discord feature, handled through the command-localisation strings |
| TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED | Standard labels defined by FIRST |
| IoC values (IPs, domains, URLs, hashes, CVE IDs, ASNs, BTC addresses) | Data |
| ATT&CK IDs (`T1059.001`, `TA0002`, `G0016`, `S0154`) and technique names | MITRE's canonical names |
| STIX, TAXII, MISP, SCO, SDO, YARA, CVSS, EPSS, KEV, CVE, CWE, CPE, ASN, RDAP, WHOIS, DNS, URL, IP | Standard names and acronyms |
| Provider and product names (VirusTotal, Shodan, AbuseIPDB, GreyNoise, abuse.ch, MalwareBazaar, ThreatFox, URLhaus, YARAify, urlscan.io, …) | Proper names |
| Placeholders: `{count}`, `{provider}`, `%(name)s` | Code. Reordering is allowed |

## Translate consistently

Preferred translations. Cells marked "—" are still open; the translator fills them in once the term is agreed.

| English | nb | es | Note |
|---|---|---|---|
| malicious | — | — | Verdict |
| suspicious | — | — | Verdict |
| harmless | — | — | Verdict |
| unknown | — | — | Verdict |
| indicator of compromise (IoC) | — | — | Keep "IoC" as the abbreviation |
| threat intelligence | — | — | |
| withheld (result withheld) | — | — | TLP ceiling notice |
| not configured | — | — | Provider status |
| feed | — | — | Intel feed |
| team | — | — | Access-control team |

## Style

- Address the user informally and directly. In Norwegian use "du", in Spanish use "tú".
- Keep messages short. Discord limits apply ([platform.md](platform.md#discord-v1)).
- Keep Markdown, emoji and line breaks where they are in the English text.
- Discord command names must stay 1–32 characters, lowercase, with no spaces.
