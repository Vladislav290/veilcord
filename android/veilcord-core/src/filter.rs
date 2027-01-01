//! Privacy Guard and WebRTC/UDP leak blocking rules for Veilcord Android.

/// Returns true if the given hostname is a Discord media or STUN/TURN endpoint
/// that must be blocked while Tor mode is active to prevent WebRTC/UDP IP leaks.
pub fn is_webrtc_leak_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    h == "discord.media"
        || h.ends_with(".discord.media")
        || h.starts_with("stun.")
        || h.starts_with("turn.")
        || h.contains(".stun.")
        || h.contains(".turn.")
        || h == "stun"
        || h == "turn"
}

/// Returns true if the given host or path belongs to Discord telemetry/analytics
/// or Sentry error reporting that Privacy Guard should block.
pub fn is_telemetry_target(host: &str, path: Option<&str>) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h == "sentry.io" || h.ends_with(".sentry.io") {
        return true;
    }

    if let Some(p) = path {
        let lower_path = p.to_ascii_lowercase();
        if is_discord_api_host(&h) && is_telemetry_api_path(&lower_path) {
            return true;
        }
    }

    false
}

fn is_discord_api_host(host: &str) -> bool {
    host == "discord.com"
        || host.ends_with(".discord.com")
        || host == "discordapp.com"
        || host.ends_with(".discordapp.com")
}

fn is_telemetry_api_path(path: &str) -> bool {
    // Strip query string if present
    let clean = path.split('?').next().unwrap_or(path);
    if !clean.starts_with("/api/") {
        return false;
    }
    let rest = &clean["/api/".len()..];
    // Handle both /api/science and /api/v9/science, /api/v10/track, /api/v9/metrics
    let after_ver = if let Some(stripped) = rest.strip_prefix('v') {
        match stripped.find('/') {
            Some(idx) if idx > 0 && stripped[..idx].chars().all(|c| c.is_ascii_digit()) => {
                &stripped[idx + 1..]
            }
            _ => rest,
        }
    } else {
        rest
    };

    after_ver == "science"
        || after_ver.starts_with("science/")
        || after_ver == "track"
        || after_ver.starts_with("track/")
        || after_ver == "metrics"
        || after_ver.starts_with("metrics/")
}

/// Checks whether a proxy connection to (host, port) should be blocked.
pub fn should_block_connection(
    host: &str,
    path: Option<&str>,
    tor_mode: bool,
    privacy_guard: bool,
) -> Option<&'static str> {
    if tor_mode && is_webrtc_leak_host(host) {
        return Some("Blocked WebRTC/media host in Tor mode");
    }
    if privacy_guard && is_telemetry_target(host, path) {
        return Some("Blocked telemetry endpoint by Privacy Guard");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_discord_media_and_stun_turn_in_tor_mode() {
        assert!(is_webrtc_leak_host("us-east123.discord.media"));
        assert!(is_webrtc_leak_host("discord.media"));
        assert!(is_webrtc_leak_host("STUN.l.google.com"));
        assert!(is_webrtc_leak_host("turn.discord.gg"));
        assert!(is_webrtc_leak_host("global.stun.twilio.com"));
        assert!(is_webrtc_leak_host("relay.turn.example.org"));
        assert!(!is_webrtc_leak_host("discord.com"));
        assert!(!is_webrtc_leak_host("cdn.discordapp.com"));
        assert!(!is_webrtc_leak_host("gateway.discord.gg"));
    }

    #[test]
    fn blocks_telemetry_paths_and_sentry() {
        assert!(is_telemetry_target("sentry.io", None));
        assert!(is_telemetry_target("o64374.ingest.sentry.io", Some("/api/1/store/")));
        assert!(is_telemetry_target("discord.com", Some("/api/v9/science")));
        assert!(is_telemetry_target("discord.com", Some("/api/v10/track?foo=bar")));
        assert!(is_telemetry_target("ptb.discord.com", Some("/api/v9/metrics")));
        assert!(is_telemetry_target("discordapp.com", Some("/api/science")));
        assert!(!is_telemetry_target("discord.com", Some("/api/v9/users/@me")));
        assert!(!is_telemetry_target("discord.com", Some("/api/v9/channels/123/messages")));
    }

    #[test]
    fn policy_respects_flags() {
        assert!(should_block_connection("eu.discord.media", None, true, false).is_some());
        assert!(should_block_connection("eu.discord.media", None, false, true).is_none());
        assert!(
            should_block_connection("discord.com", Some("/api/v9/science"), false, true).is_some()
        );
        assert!(
            should_block_connection("discord.com", Some("/api/v9/science"), true, false).is_none()
        );
    }
}
