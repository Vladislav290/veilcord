//! Proxy-level Veilcord privacy enforcement:
//! - Stream preview blocker (`POST /api/v*/streams/*/preview` -> 204 No Content) against Discord Sensor
//! - Telemetry & analytics blocker (`/science`, `/track`, `/metrics`, `/error-reporting-proxy`, `*.sentry.io`)
//! - Gateway `PRESENCE_UPDATE` (op 3) activity sanitizer
//! - VeilTunnel Tor-mode `*.discord.media` & STUN/TURN host block to prevent WebRTC UDP IP leaks

use crate::config::Config;
use phoecord_core::Val;

/// Strips optional `/api/v<N>` prefix and query string from a request path.
fn normalize_api_path(path: &str) -> &str {
    let p = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    if let Some(rest) = p.strip_prefix("/api/v") {
        let after_digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if after_digits.starts_with('/') {
            return after_digits;
        }
    }
    if let Some(rest) = p.strip_prefix("/api/") {
        if !rest.is_empty() {
            return &p[4..];
        }
    }
    p
}

/// Matches `POST /api/v*/streams/*/preview` and `POST /streams/*/preview`.
pub fn is_stream_preview_upload(method: &str, path: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let norm = normalize_api_path(path);
    let segs: Vec<&str> = norm.trim_matches('/').split('/').collect();
    matches!(segs.as_slice(), ["streams", id, "preview"] if !id.is_empty())
}

/// Matches Discord analytics, telemetry, metrics, and crash-reporting REST endpoints.
pub fn is_telemetry_request(method: &str, path: &str) -> bool {
    let norm = normalize_api_path(path);
    let is_post = method.eq_ignore_ascii_case("POST");
    (is_post && matches!(norm, "/science" | "/track" | "/metrics" | "/metrics/v2"))
        || norm == "/error-reporting-proxy"
        || norm.starts_with("/error-reporting-proxy/")
}

/// Matches third-party crash/telemetry hosts (Sentry, Datadog, Crashlytics).
pub fn is_blocked_telemetry_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "sentry.io"
        || h.ends_with(".sentry.io")
        || h == "datadoghq.com"
        || h.ends_with(".datadoghq.com")
        || h == "crashlytics.com"
        || h.ends_with(".crashlytics.com")
}

/// Returns `Some(reason)` if a REST request should be answered locally with `204 No Content`.
pub fn should_block_rest(cfg: &Config, method: &str, path: &str) -> Option<&'static str> {
    if cfg.privacy.block_stream_previews && is_stream_preview_upload(method, path) {
        return Some("stream preview upload blocked by Veilcord");
    }
    if cfg.privacy.block_telemetry && is_telemetry_request(method, path) {
        return Some("telemetry request blocked by Veilcord");
    }
    None
}

/// Returns `Some(reason)` if a `CONNECT host:port` tunnel must be refused with `403 Forbidden`.
pub fn should_block_connect(cfg: &Config, host: &str) -> Option<&'static str> {
    if cfg.privacy.block_telemetry && is_blocked_telemetry_host(host) {
        return Some("telemetry host blocked by Veilcord");
    }
    if cfg.veiltunnel.should_block_host(host) {
        return Some("voice/media host blocked in VeilTunnel Tor mode to prevent WebRTC IP leak");
    }
    None
}

/// Sanitizes outgoing Gateway frames from the client to Discord.
/// When `cfg.privacy.strip_presence_activities` is true, strips `d.activities` from
/// `PRESENCE_UPDATE` (op 3) frames so trackers like Discord Sensor cannot scrape activity.
/// Returns `true` if `payload` was modified.
pub fn sanitize_gateway_send(cfg: &Config, payload: &mut Val) -> bool {
    if !cfg.privacy.strip_presence_activities {
        return false;
    }
    if payload.get("op").and_then(Val::as_i64) != Some(3) {
        return false;
    }
    let Some(d) = payload.get_mut("d") else {
        return false;
    };
    let Some(activities) = d.get_mut("activities") else {
        return false;
    };
    let had_any = !activities.as_list().is_empty();
    if had_any {
        *activities = Val::List(Vec::new());
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoecord_core::veiltunnel::TunnelMode;
    use serde_json::json;

    #[test]
    fn blocks_stream_preview_uploads_across_api_versions() {
        assert!(is_stream_preview_upload(
            "POST",
            "/api/v9/streams/guild:1:2:3/preview"
        ));
        assert!(is_stream_preview_upload(
            "POST",
            "/api/v10/streams/call:4:5/preview?foo=1"
        ));
        assert!(is_stream_preview_upload(
            "POST",
            "/streams/guild:1:2:3/preview"
        ));
        assert!(!is_stream_preview_upload(
            "GET",
            "/api/v9/streams/guild:1:2:3/preview"
        ));
        assert!(!is_stream_preview_upload(
            "POST",
            "/api/v9/channels/123/messages"
        ));

        let mut cfg = Config::default();
        assert!(should_block_rest(&cfg, "POST", "/api/v9/streams/guild:1:2:3/preview").is_some());
        cfg.privacy.block_stream_previews = false;
        assert!(should_block_rest(&cfg, "POST", "/api/v9/streams/guild:1:2:3/preview").is_none());
    }

    #[test]
    fn blocks_telemetry_rest_and_sentry_hosts() {
        let mut cfg = Config::default();
        assert!(should_block_rest(&cfg, "POST", "/api/v9/science").is_some());
        assert!(should_block_rest(&cfg, "POST", "/api/v10/track").is_some());
        assert!(should_block_rest(&cfg, "POST", "/metrics/v2").is_some());
        assert!(should_block_rest(&cfg, "POST", "/api/v9/error-reporting-proxy/web").is_some());
        assert!(should_block_connect(&cfg, "o64374.ingest.sentry.io").is_some());
        assert!(should_block_connect(&cfg, "discord.com").is_none());

        cfg.privacy.block_telemetry = false;
        assert!(should_block_rest(&cfg, "POST", "/api/v9/science").is_none());
        assert!(should_block_connect(&cfg, "o64374.ingest.sentry.io").is_none());
    }

    #[test]
    fn tor_mode_blocks_discord_media_connect_tunnels() {
        let mut cfg = Config::default();
        assert!(should_block_connect(&cfg, "rotterdam123.discord.media").is_none());

        cfg.veiltunnel.mode = TunnelMode::Tor;
        cfg.veiltunnel.block_voice_udp_without_wg = true;
        assert!(should_block_connect(&cfg, "rotterdam123.discord.media").is_some());
        assert!(should_block_connect(&cfg, "discord.com").is_none());
    }

    #[test]
    fn strips_presence_update_activities_when_enabled() {
        let mut cfg = Config::default();
        cfg.privacy.strip_presence_activities = true;
        let mut frame = Val::from_json(json!({
            "op": 3,
            "d": {
                "since": 0,
                "status": "online",
                "afk": false,
                "activities": [{ "name": "Counter-Strike 2", "type": 0 }]
            }
        }));
        assert!(sanitize_gateway_send(&cfg, &mut frame));
        assert_eq!(
            frame.get("d").unwrap().get("status").unwrap().as_str(),
            Some("online")
        );
        assert!(
            frame
                .get("d")
                .unwrap()
                .get("activities")
                .unwrap()
                .as_list()
                .is_empty()
        );
        // Second pass makes no further change
        assert!(!sanitize_gateway_send(&cfg, &mut frame));

        // Non-PRESENCE_UPDATE frames (e.g. op 2 IDENTIFY) are untouched
        let mut other = Val::from_json(json!({ "op": 2, "d": { "activities": [{"name": "X"}] } }));
        assert!(!sanitize_gateway_send(&cfg, &mut other));
    }
}
