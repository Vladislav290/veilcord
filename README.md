<p align="center">
  <img src="docs/veilcord.svg" width="120" height="120" alt="Veilcord logo" />
</p>

<h1 align="center">Veilcord</h1>

<p align="center">
  <strong>Privacy-first native Rust mod for Discord Phoenix</strong><br />
  Local proxy defense · VeilTunnel (Tor &amp; WireGuard) · Button-only SHA-256 updater · Material 3 UI (RU / EN)
</p>

<p align="center">
  <a href="README.ru.md">Русская версия</a> ·
  <a href="docs/NETWORK.md">Network Map</a> ·
  <a href="SECURITY.md">Security Policy</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="LICENSE">GPL-3.0 License</a>
</p>

---

## What is Veilcord?

**Veilcord** is a privacy-focused native Rust modification for **Discord Phoenix** (Discord's native Rust/GPUI desktop client), forked from upstream [PhoeCord v1.6.4](https://github.com/Nanda070/phoecord) under **GPL-3.0-or-later**.

Veilcord removes spy/stalker and paid-bypass plugins, eliminates background third-party requests by default, adds a local privacy proxy shield, built-in Tor/WireGuard routing with WebRTC/UDP IP-leak protection, lossless upload metadata scrubbing, and a Material 3 settings interface in Russian and English.

## Key Features

### Privacy Shield & Anti-Tracker
- **Discord Sensor Defense:** Blocks `POST /api/v*/streams/*/preview` thumbnail uploads at the local proxy layer so third-party scrapers cannot harvest live screen-share screenshots.
- **Telemetry & Crash-Report Blocking:** Blocks `/science`, `/metrics`, `/error-reporting-proxy/`, `/crash-reports`, and Sentry hosts (`*.sentry.io`).
- **Presence Sanitization:** Optionally strips game, app, and Spotify `activities` from outgoing Gateway `PRESENCE_UPDATE` frames.
- **Token Leak Protection:** Automatically redacts Discord user/MFA tokens and `Authorization:` headers from logs, error reports, and exported backups.
- **100% Local Homograph & Phishing Guard:** Offline punycode, mixed-script Cyrillic/Latin lookalike, and brand-impersonation link checker with zero external lookups.
- **Lossless Upload Metadata Scrubber:** Strips EXIF, GPS, XMP, ICC, and comment metadata from outgoing JPEG, PNG, WebP, and MP4/MOV uploads without re-encoding image or video pixels.
- **Panic Hotkey & Screen-Share Hide Mode:** Configurable hotkey (`Ctrl+Shift+Alt+P`) and toggle to mask DMs, server names, emails, and private channels during screen sharing.
- **Interactive Network Log:** Thread-safe local ring buffer of proxy/gateway connections with one-click **Block / Unblock** host rules persisted in `config.toml`.

### VeilTunnel (Tor & WireGuard)
- **Tor Mode (SOCKS5):** Routes Discord TCP/HTTPS/Gateway traffic through a local Tor SOCKS5 proxy while hard-blocking voice/WebRTC UDP hosts (`*.discord.media`, STUN/TURN) to prevent IP leaks.
- **WireGuard Mode (TUN):** Generates sing-box WireGuard routing configs and optional **Windows Firewall Kill Switch** rules locking `Discord.exe` so direct non-VPN leaks are blocked.

### Power-User & Reliability Tools
- **Fake Deafen & Fake Mute (Microphone):** Opt-in built-in `fake_deafen` plugin (OFF by default) adapted for Veilcord Phoenix — independently control Fake Deafen (`fakeDeafen`) and Fake Mute (`fakeMute`) from the chat bar button, voice channel right-click menu, or `/phoecord fakedeafen [on|off]`.
- **Button-Only Smart Updater:** Strictly manual (`AUTO_UPDATE = false`, zero background polling). Checks `Vladislav290/veilcord` GitHub Releases only when clicked, verifies exact SHA-256 against `SHA256SUMS.txt` before unpacking, and saves a full rollback backup before applying.
- **Encrypted Local Vault & Backups:** Opt-in AES-256-GCM + PBKDF2-HMAC-SHA256 encrypted deleted-message log and password-protected `.veilbackup` settings export/import that explicitly strips and rejects any token, cookie, or secret keys.
- **Safe Mode:** Automatically holds all plugins after 2 consecutive startup crashes/freezes and resets on a clean start.
- **Plugin Conflict Warnings & Profiler:** Surfaces known plugin conflicts in the Plugins tab and tracks per-plugin startup time and memory footprint.
- **Local Notes/Reminders & Offline GDPR Archive Viewer:** Encrypted local notes/reminders and a 100% offline viewer/searcher for Discord's official GDPR data package (`account/user.json`, `messages/index.json`, JSON/CSV).
- **Material 3 Themes & Performance Mode:** Includes `veilcord-violet`, `veilcord-pitch-black`, and `veilcord-midnight-slate` themes plus Low-Overhead / Stream Performance Mode.

## Honest Limitations: What Client-Side Privacy Can & Cannot Hide

Veilcord protects what leaves your PC, but **no client mod can override Discord's own server-side visibility**:
- **Public Voice Channels & Discord Sensor:** Blocking `/streams/*/preview` prevents live screenshot thumbnails from being uploaded, and stripping `PRESENCE_UPDATE` hides game/app status. However, if you join a public server's voice channel where a third-party scraper bot is also present, Discord's server still broadcasts your join/leave/mute/deafen events to everyone in that guild.
- **Server-Side Logging:** Messages you send to Discord servers are stored on Discord's servers regardless of client mods.
- **Tor & Voice:** Tor only transports TCP; Discord voice uses UDP/WebRTC. In Tor mode, Veilcord intentionally blocks voice hosts to prevent your real IP from leaking around Tor. Use WireGuard mode for private voice calls.

## Verification Status (Honest Report)

- **Verified automatically in Windows x64 CI (GitHub Actions):**
  - `cargo fmt --all -- --check`
  - `cargo clippy` on Windows x64
  - Full Rust unit & integration test suite (`cargo test`)
  - JS/TS plugin runtime tests and `phoecord_js_engine.wasm` build
  - Release packaging (`veilcord-*-windows-x86_64.zip` + `SHA256SUMS.txt`)
- **Needs live testing on a real Windows PC:**
  - Launching against a live Discord Phoenix installation and account
  - Live voice call testing (Fake Deafen / Fake Mute, WireGuard TUN voice routing)
  - Live Tor SOCKS5 and Windows Firewall kill switch enforcement

## Credits & License

- **Veilcord:** Created and maintained by **Vladislav (`Vladislav290`)**, built with **Claude** and **Grok**.
- **Upstream:** Based on [`Nanda070/phoecord`](https://github.com/Nanda070/phoecord) (PhoeCord v1.6.4).
- **License:** **GNU General Public License v3.0 or later (GPL-3.0-or-later)**. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`LICENSES/`](LICENSES/).
