# Chat platform integrations

Ravn's core does not depend on any chat platform. Each platform is an **adapter** in `src/ravn/adapters/<platform>/` ([architecture.md §1](architecture.md#1-overview)). An adapter does four things:

1. Connects to the platform and receives commands.
2. Builds a platform-neutral `Request` with the platform context (server, channel, user and locale).
3. Calls the task engine.
4. Renders the `TaskResult` in the platform's own format, in the requester's language, following the safety rules (defang, no link previews, no mentions, escaped markdown).

## Overview

| Platform | Status | SDK (licence) | Connection | Inbound port needed? | Context (server / channel) | User locale from |
|---|---|---|---|---|---|---|
| Discord | **v1** | discord.py (MIT) | Gateway WebSocket (outbound) | No | Server (guild) and channel; threads use their parent channel | Discord client locale |
| Slack | Later | slack-bolt (MIT) | Socket Mode (outbound) | No | Workspace and channel | Slack user locale (TODO: verify API) |
| Mattermost | Later | Own httpx + websockets client | WebSocket (outbound) + REST | No for mentions; yes for native slash commands | Team and channel | Mattermost user profile `locale` |
| Microsoft Teams | Later | Teams SDK for Python (TODO: verify licence) | HTTPS webhook from Microsoft (inbound) | **Yes**: public HTTPS endpoint | Team and channel | Activity `locale` |
| Matrix | TODO | mautrix-python (MPL-2.0) | Client-server sync (outbound) | No | Room or space | None in the protocol, so user preference or default |

Every platform gets the same personal language command (`language`). Where the platform gives Ravn no client locale, the [precedence rules](architecture.md#11-rendering-and-i18n) fall through to `RAVN_DEFAULT_LOCALE`.

---

## Discord (v1)

**Setup**

1. Create an application in the Discord Developer Portal and add a bot user. Put its token in `RAVN_DISCORD_TOKEN`.
   - Getting started: https://docs.discord.com/developers/quick-start/getting-started
   - discord.py docs: https://discordpy.readthedocs.io/
2. Install the bot with the scopes `bot` and `applications.commands`. Give it only these permissions:
   - View Channels
   - Send Messages
   - Send Messages in Threads
   - Create Public Threads
   - Embed Links
   - Attach Files
3. **No privileged intents** are needed (Message Content, Server Members and Presence all stay off). Ravn only uses the non-privileged Guilds intent, to know which channel a thread belongs to. Slash commands and message context menus deliver their own input.
4. **Decide who can use Ravn.** Ravn has no access control of its own: everyone who can use its commands can run every task and sees every result, including TLP:RED ([ADR-0006](adr/0006-open-access.md)). Control it in Discord:
   - In the Developer Portal, turn off **Public Bot**, so only the application's owners can add it to a server.
   - Install it only in servers where everyone may see everything.
   - To limit it to some roles or channels, use **Server Settings → Integrations → Ravn** and set who may use its commands and where.

**Commands**

- **Slash commands** live under one group: `/ravn ip`, `/ravn hash`, … Every task also has an optional `tlp` option.
- **Message context menu:** "Ravn: extract & enrich".
- **Registration:** commands are registered globally. For instant registration while developing, set `RAVN_DISCORD_SYNC_GUILD_IDS` to register them on specific servers instead.

**Context**

- `guild_id` and `channel_id` are recorded in the log and used to find your latest result for `export`.
- Commands work the same in channels, threads and DMs.

**Rendering**

- **Layout:**
  - One embed per result. The colour shows the verdict, there is one field per provider, and the footer shows the result TLP.
  - Buttons: 🌐 Show in my language · JSON · STIX.
  - Larger results are attached as files.
- **Safety:**
  - Every message is sent with `AllowedMentions.none()`.
  - Ravn never puts URLs in message content. Results live in Ravn's own embed, where Discord does not unfurl links, and plain-text replies are sent with embeds suppressed.
  - IoCs, and URLs inside source data, are defanged. Markdown and mentions in source data are escaped.
- **Ephemeral replies** are used for refusals, the language confirmation, status, help, and the JSON/STIX/export files.

**Platform limits to respect**

| Limit | Value |
|---|---|
| Acknowledge an interaction within | 3 s (Ravn defers immediately) |
| Follow-up tokens valid for | 15 minutes. Longer jobs post a normal channel message |
| Subcommands per group | 25 |
| Command and option names | 1–32 characters, lowercase |
| Embeds | Up to 25 fields, about 6 000 characters in total |
| Message content | 2 000 characters |

**Locale.** `interaction.locale` gives the user's client language. Discord codes are mapped to Ravn locales: `no` → `nb`, `es-ES` and `es-419` → `es`. Command names and descriptions are localised through discord.py's `Translator`.

---

## Slack (later)

- **SDK:** slack-bolt for Python, in Socket Mode. It needs an app-level token (`xapp-…`) and a bot token (`xoxb-…`), and no inbound port.
  - Bolt for Python: https://docs.slack.dev/tools/bolt-python/
  - The Deno Slack SDK, linked in the original README, is for apps hosted on Slack's own platform and needs a paid plan. It does not fit Ravn.
- **Commands:** one slash command, `/ravn <task> <value> [tlp:<label>]`, because Slack has no native subcommands. A message shortcut provides "extract & enrich".
- **Context:** workspace (`team_id`) and `channel_id`. Thread replies share the parent channel ID.
- **Rendering:**
  - Block Kit, with `unfurl_links` and `unfurl_media` set to false.
  - Ephemeral replies through `chat.postEphemeral`.
  - Escape `&`, `<` and `>` in all untrusted text, so it cannot form `<!channel>`-style mentions or links.
- **Limits:** acknowledge within 3 s; Block Kit block and text limits apply.

## Mattermost (later)

- **Client:** our own small `httpx` + `websockets` client. The common `mattermostdriver` library is no longer actively maintained.
- **Setup:** create a bot account and a personal access token. Reference: https://docs.mattermost.com/api/reference/create-bot
- **Commands:**
  - `@ravn <task> <value>` mentions, received over the WebSocket. No inbound port is needed.
  - Native custom slash commands need Mattermost to call an HTTPS endpoint on Ravn (inbound). They are optional.
- **Context:** `team_id` and `channel_id`.
- **Rendering:** Markdown with message attachments; ephemeral posts for refusals.
  - Link previews are a server setting. Defanging stops previews of IoCs anyway (TODO: check per-post preview suppression).
- **Locale:** the `locale` field in the user's Mattermost profile.

## Microsoft Teams (later)

- **SDK:** Teams SDK for Python. It replaces Bot Framework SDK, which is archived and whose support ended on 2025-12-31.
  - Teams SDK: https://learn.microsoft.com/en-us/microsoftteams/platform/teams-sdk/welcome
  - Bot Framework channel docs: https://learn.microsoft.com/en-us/azure/bot-service/channel-connect-teams?view=azure-bot-service-4.0
- **Setup:**
  - A Microsoft Entra app registration and an Azure Bot resource.
  - A Teams app manifest.
  - A **public HTTPS messaging endpoint**: Ravn serves it from its FastAPI app, behind a reverse proxy with TLS. Teams is the only planned platform that needs inbound access.
- **Commands:**
  - `@Ravn <task> <value>` messages, with a command menu defined in the manifest.
  - A message action for "extract & enrich".
- **Context:** the team ID and channel ID from the activity's channel data. One-to-one chats count as DMs.
- **Rendering:** Adaptive Cards; ephemeral-style replies through 1:1 messages.
- **Locale:** the activity's `locale` field.

## Matrix (TODO)

- **SDK:** mautrix-python (MPL-2.0), using client-server sync. Outbound only; self-hostable homeservers.
  - mautrix-python: https://github.com/mautrix/python
- **Why:** Matrix is open source, federated and self-hostable. That covers the same risk as AI tools becoming unavailable: US-hosted chat services could become unavailable too.
- **Commands:** `!ravn <task> <value>` or mentions. Matrix has no native slash commands for bots.
- **Context:** room ID, optionally grouped by space.
- **Rendering:** HTML formatted body. Link previews are generated client-side, so defanging is essential.
- **Open question:** end-to-end encrypted rooms need a crypto store (TODO: evaluate before implementing).
