# Veilcord Android

Minimalist Material 3 Android client for Discord with an embedded Rust Tor core (`arti-client`).

## Highlights / Особенности
- **Embedded Tor (Arti / Rust):** No Orbot or Tor Browser required. `android/veilcord-core` compiles to `libveilcord_core.so` via `cargo-ndk`, bootstraps Tor in-process with live progress, and runs a local dual-protocol HTTP CONNECT + SOCKS5 proxy on `127.0.0.1` (random free port).
- **WebRTC / UDP IP-leak protection:** In Tor mode, `*.discord.media`, `stun.*`, and `turn.*` are blocked in both the Rust proxy and WebView, and `RTCPeerConnection` / `getUserMedia` are disabled via JS injection. Voice/calls are intentionally disabled in Tor mode.
- **Privacy Guard:** Blocks Discord telemetry (`/api/v*/science`, `/api/v*/track`, `/api/v*/metrics`) and Sentry endpoints.
- **Calm Material 3 UI (RU + EN):** Violet (`#1C172E` / `#5B3DF0` / `#8B6CFF`), Pitch Black, and Midnight Slate themes in Dark and Light modes, with a compact top bar and collapsible Advanced settings.
- **No telemetry, no token storage:** You sign in directly inside Discord's web app (`https://discord.com/app`).
- **License:** GPL-3.0-or-later.
