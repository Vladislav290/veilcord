<p align="center">
  <img src="docs/veilcord.svg" width="100%" alt="Veilcord — Private Discord Phoenix Client for Windows" />
</p>

<p align="center">
  <strong>Privacy-first, lightweight native Rust client for Discord Phoenix on Windows</strong><br />
  Local Privacy Proxy · VeilTunnel (Tor &amp; WireGuard) · Low RAM &amp; CPU · Button-Only SHA-256 Updater · Material 3 UI (RU / EN)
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

**Veilcord** is a privacy-focused, lightweight native Rust client for **Discord Phoenix** (Discord's native Rust/GPUI desktop app) built for Windows.

Veilcord eliminates background telemetry and unsolicited third-party network calls by default, adds a local privacy proxy shield, built-in Tor and WireGuard routing with WebRTC/UDP IP-leak protection, lossless upload metadata scrubbing, Fake Deafen &amp; Fake Mute controls, low-overhead memory/CPU tuning, and a sleek Material 3 dark-purple interface in Russian and English.

## Key Features

### Privacy Shield &amp; Anti-Tracker
- **Stream Preview Defense:** Blocks `POST /api/v*/streams/*/preview` thumbnail uploads at the local proxy layer so third-party scrapers cannot harvest live screen-share screenshots.
- **Telemetry &amp; Crash-Report Blocking:** Blocks `/science`, `/metrics`, `/error-reporting-proxy/`, `/crash-reports`, and Sentry hosts (`*.sentry.io`).
- **Presence Sanitization:** Optionally strips game, app, and Spotify `activities` from outgoing Gateway `PRESENCE_UPDATE` frames.
- **Token Leak Protection:** Automatically redacts Discord user/MFA tokens and `Authorization:` headers from logs, error reports, and exported backups.
- **100% Local Homograph &amp; Phishing Guard:** Offline punycode, mixed-script Cyrillic/Latin lookalike, and brand-impersonation link checker with zero external lookups.
- **Lossless Upload Metadata Scrubber:** Strips EXIF, GPS, XMP, ICC, and comment metadata from outgoing JPEG, PNG, WebP, and MP4/MOV uploads without re-encoding image or video pixels.
- **Panic Hotkey &amp; Screen-Share Hide Mode:** Configurable hotkey (`Ctrl+Shift+Alt+P`) and toggle to mask DMs, server names, emails, and private channels during screen sharing.
- **Interactive Network Log:** Bounded local ring buffer of proxy/gateway connections with one-click **Block / Unblock** host rules persisted in `config.toml`.

### VeilTunnel (Tor &amp; WireGuard)
- **Tor Mode (SOCKS5):** Routes Discord TCP/HTTPS/Gateway traffic through a local Tor SOCKS5 proxy while hard-blocking voice/WebRTC UDP hosts (`*.discord.media`, STUN/TURN) to prevent IP leaks.
- **WireGuard Mode (TUN):** Generates WireGuard routing configs and optional **Windows Firewall Kill Switch** rules locking `Discord.exe` so direct non-VPN leaks are blocked.

### Low RAM &amp; CPU Footprint
- **Bounded Async Runtime:** Caps the local proxy worker pool to 2–4 threads (instead of spawning a thread per logical CPU core) and limits blocking threads to save tens of megabytes of thread stacks and idle wakeups.
- **Bounded In-Memory Caches:** Caps the message-fact index, Network Log ring buffer, and encrypted deleted-message vault so RAM stays predictable over long sessions.
- **Low-Idle Polling:** Relaxed background refresh and UI repaint intervals avoid unnecessary disk scans and GPU/CPU wakeups while idle.
- **Material 3 Themes &amp; Stream Performance Mode:** Ships with 3 dark-purple themes (`veilcord-violet`, `veilcord-pitch-black`, `veilcord-midnight-slate`) and a Performance Mode toggle for screen sharing.

### Power-User &amp; Reliability Tools
- **Fake Deafen &amp; Fake Mute (Microphone):** Opt-in built-in `fake_deafen` plugin (OFF by default) — independently control Fake Deafen (`fakeDeafen`) and Fake Mute (`fakeMute`) from the chat bar button, voice channel right-click menu, or slash commands.
- **Button-Only Smart Updater:** Strictly manual (`AUTO_UPDATE = false`, zero background polling). Checks `Vladislav290/veilcord` GitHub Releases only when clicked, verifies exact SHA-256 against `SHA256SUMS.txt` before unpacking, and saves a full rollback backup before applying.
- **Encrypted Local Vault &amp; Backups:** Opt-in AES-256-GCM + PBKDF2-HMAC-SHA256 encrypted deleted-message log and password-protected `.veilbackup` settings export/import that explicitly strips and rejects any token, cookie, or secret keys.
- **Safe Mode:** Automatically holds all plugins after 2 consecutive startup crashes/freezes and resets on a clean start.
- **Plugin Conflict Warnings &amp; Startup Profiler:** Flags mutually conflicting plugins and records startup timing &amp; memory telemetry.
- **Local Notes, Reminders &amp; Offline Discord Archive Viewer:** Store encrypted-ready local notes/reminders and browse exported Discord Data Packages completely offline.

## Honest Scope of Client-Side Privacy

Veilcord controls what leaves your machine, but **no client-side tool can hide server-side state**:
- **Public Voice Channels:** Blocking `/streams/*/preview` prevents stream screenshot harvesting and `PRESENCE_UPDATE` scrubbing hides game status, but joining a public voice channel on a server with a scraper bot still broadcasts join/leave/mute events from Discord's servers.
- **Server-Side Message Storage:** Messages sent to Discord remain stored on Discord's servers regardless of client settings.
- **Tor &amp; Voice:** Tor only transports TCP, while Discord voice uses UDP/WebRTC. In Tor mode Veilcord intentionally blocks voice hosts so your real IP cannot leak around Tor; use WireGuard mode for private voice calls.

## Installation (Windows x64)

1. Download `veilcord-*-windows-x86_64.zip` and `SHA256SUMS.txt` from [Releases](https://github.com/Vladislav290/veilcord/releases).
2. Verify the archive checksum in PowerShell:
   ```powershell
   Get-FileHash .\veilcord-*-windows-x86_64.zip -Algorithm SHA256
   ```
   Compare the output against `SHA256SUMS.txt`.
3. Extract the archive and run the Veilcord desktop installer window.

## Verification Status

- **Automated Windows x64 CI (GitHub Actions):**
  - `cargo fmt --all -- --check`
  - `cargo clippy` on Windows x64
  - Full Rust test suite (`cargo test`)
  - JS/TS plugin tests and WASM engine build
  - Release packaging (`veilcord-*-windows-x86_64.zip` + `SHA256SUMS.txt`)
- **Requires Live Verification on a Real Windows PC:**
  - Live launch with a real Discord Phoenix installation &amp; account
  - Live voice calls (Fake Deafen / Fake Mute, WireGuard TUN voice)
  - Live Tor SOCKS5 routing and Windows Firewall kill-switch rules

## License

- **Veilcord** is maintained by **Vladislav (`Vladislav290`)**.
- Licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`LICENSES/`](LICENSES/) for full license text and third-party notices.
