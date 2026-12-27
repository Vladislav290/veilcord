# Changelog

All notable changes to **Veilcord** are documented in this file.

## [1.0.0] - 2026-12-27

### Added
- **Privacy Shield & Anti-Tracker:**
  - Local proxy blocking of `POST /api/v*/streams/*/preview` (Discord Sensor screenshot defense).
  - Blocking of Discord telemetry/analytics (`/science`, `/metrics`, `/error-reporting-proxy/`, `/crash-reports`) and Sentry hosts.
  - Optional stripping of `activities` from outgoing Gateway `PRESENCE_UPDATE` frames.
  - Automatic token redaction in logs, reports, and backups.
  - 100% offline punycode, mixed-script homograph, and lookalike phishing link guard.
  - Lossless upload metadata scrubber for JPEG (EXIF/APP1/APP2/COM/XMP/GPS), PNG (`eXIf`/`tEXt`/`zTXt`/`iTXt`/`tIME`), WebP (`EXIF`/`XMP `), and MP4/MOV (`udta`/`meta`).
  - Panic button hotkey (`Ctrl+Shift+Alt+P`) and Screen-Share Hide mode (redacts DMs, server names, emails, and private channels).
  - Interactive local Network Log ring buffer with Block/Unblock host controls.
- **VeilTunnel:**
  - Built-in Tor (SOCKS5) and WireGuard (TUN) routing config generation with WebRTC/UDP voice host blocking in Tor mode and Windows Firewall kill switch commands.
- **Button-Only Smart Updater:**
  - Strictly manual (`AUTO_UPDATE = false`) GitHub Releases checker for `Vladislav290/veilcord` with `SHA256SUMS.txt` verification, ZipSlip protection, and automatic rollback on failure.
- **Power-User & Reliability Features:**
  - Restored & adapted `fake_deafen` plugin supporting both Fake Deafen and Fake Mute (microphone) independently (off by default).
  - Opt-in AES-256-GCM encrypted local deleted-message log (`DeletedMessageVault`).
  - Password-protected `.veilbackup` settings export/import with strict token/secret stripping and rejection.
  - Safe Mode automatic recovery after 2 consecutive crashes/freezes.
  - Plugin conflict detector (surfaced in Plugins tab) and per-plugin startup/RAM profiler.
  - Encrypted local notes/reminders store and 100% offline Discord GDPR data archive viewer.
- **Material 3 UI & Themes:**
  - Privacy Center, VeilTunnel controls, RU/EN translations, and 3 themes (`veilcord-violet`, `veilcord-pitch-black`, `veilcord-midnight-slate`).
- **Documentation & Network Audit:**
  - Added `README.md`, `README.ru.md`, `SECURITY.md`, `CHANGELOG.md`, and `docs/NETWORK.md`.

### Changed
- Archived 7 spy/paid-bypass upstream plugins (`fake_nitro`, `fake_profile_themes`, `follow_user`, `quest_master`, `show_hidden_channels`, `voice_channel_log`, `user_voice_show`) and disabled third-party requests by default.
