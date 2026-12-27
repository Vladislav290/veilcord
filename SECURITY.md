# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Security & Privacy Guarantees

- **Zero Telemetry & Zero Custom Servers:** Veilcord never phones home, never collects analytics, and connects only to Discord endpoints (or the user's own local Tor/WireGuard tunnel) and, strictly on manual button click, GitHub Releases for `Vladislav290/veilcord`.
- **SHA-256 Verified Manual Updates:** `AUTO_UPDATE` is hard-coded to `false`. Manual updates verify the exact SHA-256 digest from `SHA256SUMS.txt` and create a rollback backup before replacing any files.
- **No Token Persistence in Backups or Logs:** Discord tokens, MFA tokens, cookies, and `Authorization:` headers are automatically redacted from logs and stripped/rejected in `.veilbackup` files.
- **Authenticated Local Encryption:** Opt-in local vaults and settings backups use AES-256-GCM with PBKDF2-HMAC-SHA256 (100,000 iterations), random 16-byte salt, and random 12-byte nonce.

## Reporting a Vulnerability

Please report security issues privately through GitHub's **Private Vulnerability Reporting** (Security tab of `Vladislav290/veilcord`) rather than opening a public issue. Include:

1. Affected component (proxy, loader, updater, metadata scrubber, VeilTunnel, or plugin).
2. Steps to reproduce or minimal proof-of-concept.
3. Expected vs. actual security behavior.

Never include real Discord tokens, passwords, or private account data in vulnerability reports.
