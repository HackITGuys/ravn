# HITG-CTI-bot

This repository contains a service bot for integrating with Slack, Mattermost, Discord and Teams.

Its purpose is to facilitate automated enrichment of threat intel in form of IoCs like, hashes, IPs, domains, URIs and more.

It will contain threat intel enrichments from OSINT and closed sources based on API integratins and are written in Rust.  
The development is mainly done via Claude to make this available, but is meant for futureproofing this functionality in the case of AI coding tools and AI assisted tools gets stranded, embargoed or by other measn get impossible to utilise.

THe users will interact with a single bot that has a set of integrations/tasks available. the bot will take arguments for the task and perform the task

TODO: create a MCP integration for this API bot. 


## Details for building
* Implement in Python
* Use FastAPI
* Use Pydantic and its config loader to handle config from environment variables
* It shall build a self contained docker image
* All dependencies shall be version controleld
* Use poetry or UV not pip
* Docker shall use all the latest images and prefferably alpine images
* Implement multilanguage support via i18n type method
* Use opensource
* If CLI is needed use Click
* Logs shall follow the syslog levels 1-7 and allow for setting the loglevel and output to log file and stdout
* The bot should be possible to lock down.
* if possible, it should be able to restrict access to tools based on user and or team/group memberships.
    * meaning certain functions should not be accessible from certain channels and by users
* Create predefined "skils" / "tasks" that perform a set of predefined actions, and return a result to the query.
    * eg. IoC enrichment of IPs, that fetches AbuseIPDB, IPinfo, criminalip, shodan, c99nls reverse IP lookup, and more.  THen present the data back based on the findings.


## Details for AI
* The following agents / skills shall exist
    * Vulnearbility investigator, whom finds vulnerablities in the codebase and design choices
    * Translator, one that perform translations of texts to defined languages
    * 

## Tool integrations
This has API connections to the following services and a bot command for performing standard tasks:

| Tool | Accessible tools | API doc | Category | Input data | Required params | comments |
| -- | --- | --- | --- | --- | --- |
| Have I Been Pwnd API  | email address lookup, organisation lookup |  |  |  |  |
| VirusTotal            | Hash lookup | https://docs.virustotal.com/reference | https://haveibeenpwned.com/API/v3 |  |  |
| Shodan                | IP lookup, Search | https://developer.shodan.io/api |  |  |  |
| c99nl                 | Subdomain enumerator, IP lookup, Whois | https://api.c99.nl |  |  |  |
| Dependency Tracker    | Vulnerability data | https://docs.dependencytrack.org/integrations/rest-api/ |  |  |  |
| FreshRSS              | News aggregation | https://freshrss.github.io/FreshRSS/en/developers/06_GoogleReader_API.html |  |  |  |
| NVD                   | Vulnerability data | https://nvd.nist.gov/developers/vulnerabilities |  |  |  |
| Vuln Check            |  | https://docs.vulncheck.com/api/v3 |  |  |  |
| AbuseIPDB             | IP reputation | https://docs.abuseipdb.com |  |  |  |
| URLscan.io            | URL phishing test | https://docs.urlscan.io/apis/urlscan-openapi/generic |  |  |  |
| URLScan.net           | URL phishing test | https://docs.urlquery.net/docs/api/overview |  |  |  |
| abuse.ch: hunting     | Threat hunting  | https://hunting.abuse.ch/api/ |  |  |  |
| abuse.ch: MalwareBazaar Community | Malware samples | https://bazaar.abuse.ch/api/ |  |  |  |
| abuse.ch: MalwareBazaar Business | Malware samples | https://www.spamhaus.com/data-access/abusech-api/ |  |  |  |
| abuse.ch: URL Haus    | URL reputation | https://urlhaus.abuse.ch/api/ |  |  |  |
| abuse.ch: Threat Fox  | IoC sharing | https://threatfox.abuse.ch/api/ |  |  |  |
| SSL Blacklist         | SSL Cert Blocklist |  |  |  |  |
| abuse.ch: Yara IFY    |  | https://yaraify.abuse.ch/api/ |  |  |  |
| Att&ck                | Framework |  |  |  |  |
| CIRCL                 |  |  |  |  |  |
| ransomwhe.re          |  |  |  |  |  |
| ipinfo.io: lite             |  | https://ipinfo.io/developers/lite-api |  |  |  |
| ipinfo.io: max             |  | https://ipinfo.io/developers/max-api |  |  |  |
| criminalip.io         |  | https://search.criminalip.io/developer/filters-and-tags/filters |  |  |  |
| OTX                   |  | https://otx.alienvault.com/assets/static/external_api.html |  |  |  |
| MISP                  | Threat intel |  |  |  |  |
| VXUnderground         | Malware samples |  |  |  |  |




## Bot creation documentations
### Discord
https://docs.discord.com/developers/quick-start/getting-started

### Slack
https://docs.slack.dev/tools/deno-slack-sdk/tutorials/announcement-bot/


### Mattermost
https://docs.mattermost.com/api/reference/create-bot


### Teams
https://learn.microsoft.com/en-us/azure/bot-service/channel-connect-teams?view=azure-bot-service-4.0

