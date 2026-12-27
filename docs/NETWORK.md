# Veilcord Network & Third-Party Connections (`docs/NETWORK.md`)

Veilcord is built on a **privacy-first, zero-surprise** network policy:

- **Zero telemetry, zero analytics, zero ads, zero external Veilcord servers.**
- **All third-party (non-Discord) plugin connections are OFF by default.** Nothing contacts a third-party server unless you explicitly enable that specific opt-in plugin (or explicitly set `VEILCORD_CATALOG_URL` / `PHOECORD_CATALOG_URL`).
- **Remote plugin catalog & self-updater are disabled by default** (no background requests to upstream PhoeCord or third-party servers).
- **By default on startup**, Veilcord only proxies your normal Discord traffic (`discord.com`, `gateway.discord.gg`, etc.) while **actively blocking**:
  - Discord stream preview uploads (`POST /api/v*/streams/*/preview`) — protects against Discord Sensor & server-bot screenshot scrapers.
  - Discord telemetry & crash reporting (`/science`, `/track`, `/metrics`, `/error-reporting-proxy`, `*.sentry.io`).

---

## 1. Opt-in Plugins That Contact Third-Party (Non-Discord) Servers

Every plugin below is **OFF by default** in Veilcord. Each plugin can only reach the exact hosts declared in its manifest `fetch` allowlist (enforced by `phoecord-transport`).

| Plugin ID | Default | External Domain(s) | Purpose |
| :--- | :--- | :--- | :--- |
| `dearrow` | **OFF** | `sponsor.ajay.app` | Fetches crowd-sourced non-clickbait YouTube titles/thumbnails for embedded videos |
| `decor` | **OFF** | `decor.fieryflames.dev` | Loads custom third-party avatar decorations |
| `fix_embeds` | **OFF** | `fxtwitter.com`, `vxtwitter.com`, `ddinstagram.com`, `tnktok.com` (and configured embed mirrors) | Rewrites X / Instagram / TikTok links for working embeds |
| `gif_provider_switcher` | **OFF** | `tenor.googleapis.com`, `api.giphy.com` | Queries alternate GIF search providers when selected |
| `global_badges` | **OFF** | `phoecord.dev` (and third-party badge APIs if enabled) | Fetches third-party client-mod profile badges (disabled by default in Veilcord) |
| `music_rich_presence` | **OFF** | `ws.audioscrobbler.com` (Last.fm), `api.listenbrainz.org`, `musicbrainz.org` | Reads currently playing track for rich presence |
| `petpet` | **OFF** | `raw.githubusercontent.com` (frame sprites) + Discord CDN | Downloads petpet GIF frame templates on demand |
| `review_db` | **OFF** | `manti.vendicated.dev` | Reads/submits community user reviews |
| `spotify_controls` | **OFF** | `api.spotify.com` | Controls playback / reads track state when linked |
| `timezone_db` | **OFF** | Configured timezone database API host | Looks up users' opt-in timezones |
| `translate` | **OFF** | Configured translation API host (e.g., Google / DeepL) | Translates messages on explicit user action |
| `usrbg` | **OFF** | USRBG banner CDN host | Loads third-party profile banners |

---

## 2. Opt-in Plugins That Only Contact Discord's Own CDN / Media

These plugins do not contact third-party servers; they only fetch from Discord's own `cdn.discordapp.com` / `media.discordapp.net` when enabled and invoked by the user:

- `copy_file_contents` (fetches attached text file to copy to clipboard)
- `expression_manager` (fetches emoji/sticker images from Discord CDN)
- `pdf_preview` (fetches attached PDFs from Discord CDN for local preview)
- `soundboard_to_voice` (fetches server soundboard audio from Discord CDN)
- `voice_messages` (fetches/uploads voice message audio on Discord CDN)

---

## 3. Core Components & Disabled Upstream Services

| Component | Default | External Domain(s) | Status in Veilcord |
| :--- | :--- | :--- | :--- |
| Remote Plugin Catalog (`phoecord-catalog`) | **OFF** | None (`DEFAULT_URL = ""`) | Disabled by default; only active if user sets `VEILCORD_CATALOG_URL` or `PHOECORD_CATALOG_URL` |
| Upstream Auto-Updater | **OFF** | None | Disabled; no background update pings to upstream PhoeCord |
| Local Link & Homograph Guard | **ON** | **None (100% local)** | Purely offline punycode, mixed-script homograph, and lookalike phishing analysis |
| VeilTunnel (`Off` / `Tor` / `WireGuard`) | **Off** (user-selectable) | Local `127.0.0.1` SOCKS5 or user's own WireGuard endpoint | Routes Discord traffic through Tor (with strict `*.discord.media` / voice UDP block) or WireGuard TUN + Windows Firewall kill switch |

---

## 4. Excluded (Archived) Plugins

The following upstream plugins are archived and cannot be enabled in Veilcord:

- **Paid-feature bypasses:** `fake_nitro`, `fake_profile_themes`
- **Stalking / surveillance / deception:** `fake_deafen`, `follow_user`, `voice_channel_log`, `user_voice_show`
- **Ban-risk / ToS abuse:** `quest_master`, `show_hidden_channels`
- **Archived upstream:** `custom_rpc`
