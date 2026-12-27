//! Proxy-level Veilcord privacy enforcement:
//! - Blocks Discord stream preview thumbnail uploads (`POST /api/v*/streams/*/preview`) to defend
//!   against Discord Sensor scraping.
//! - Blocks Discord telemetry/analytics/crash-report endpoints and Sentry hosts.
//! - Enforces user-defined `blocked_hosts` and records requests into the interactive `NetworkLog`.
//! - Strips `activities` from outgoing Gateway `PRESENCE_UPDATE` frames when configured.
//! - Scrubs EXIF/GPS/XMP/comment metadata from outgoing photo/video uploads when enabled.
//! - Enforces VeilTunnel Tor-mode UDP/voice host blocking to prevent WebRTC IP leaks.

use phoecord_core::Val;
use phoecord_core::metadata_scrubber;
use phoecord_core::privacy::{NetworkStatus, global_network_log, is_host_in_blocklist};
use phoecord_transport::config::Config;

/// Returns `true` if `(method, path)` is a stream preview thumbnail upload
/// (`POST /api/v*/streams/*/preview`), which third-party scrapers like Discord Sensor harvest.
pub fn is_stream_preview_upload(method: &str, path: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let clean = path.split('?').next().unwrap_or(path);
    let segments: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 5
        && segments[0] == "api"
        && segments[1].starts_with('v')
        && segments[2] == "streams"
        && segments[4] == "preview"
    {
        return true;
    }
    if segments.len() >= 3 && segments[0] == "streams" && segments[2] == "preview" {
        return true;
    }
    false
}

/// Returns `true` if `(method, path)` is a Discord telemetry, science, metrics, or crash-report
/// endpoint.
pub fn is_telemetry_request(method: &str, path: &str) -> bool {
    let clean = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    if clean.ends_with("/science")
        || clean.ends_with("/metrics")
        || clean.ends_with("/metrics/v2")
        || clean.contains("/error-reporting-proxy/")
        || clean.contains("/crash-reports")
        || clean.ends_with("/track")
    {
        return true;
    }
    method.eq_ignore_ascii_case("POST") && clean.contains("/telemetry")
}

/// Returns `true` if `host` belongs to Sentry or a known Discord crash/telemetry collector.
pub fn is_blocked_telemetry_host(host: &str) -> bool {
    let h = host
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    h == "sentry.io"
        || h.ends_with(".sentry.io")
        || h == "o64374.ingest.sentry.io"
        || h == "telemetry.discord.com"
        || h == "metrics.discord.com"
}

/// Decides whether an intercepted REST request should be blocked locally (returns a reason).
/// Also records the request in Veilcord's local `NetworkLog`.
pub fn should_block_rest(cfg: &Config, method: &str, path: &str) -> Option<&'static str> {
    if cfg.privacy.block_stream_previews && is_stream_preview_upload(method, path) {
        global_network_log().record(
            "discord.com",
            method,
            path,
            NetworkStatus::Blocked,
            Some("stream preview upload blocked".into()),
        );
        return Some("Veilcord blocked stream preview upload (Discord Sensor defense)");
    }
    if cfg.privacy.block_telemetry && is_telemetry_request(method, path) {
        global_network_log().record(
            "discord.com",
            method,
            path,
            NetworkStatus::Blocked,
            Some("telemetry blocked".into()),
        );
        return Some("Veilcord blocked Discord telemetry/analytics request");
    }
    global_network_log().record("discord.com", method, path, NetworkStatus::Allowed, None);
    None
}

/// Decides whether a CONNECT tunnel to `host` should be blocked locally.
/// Checks telemetry hosts, VeilTunnel Tor-mode voice UDP protection, and user `blocked_hosts`.
pub fn should_block_connect(cfg: &Config, host: &str) -> Option<&'static str> {
    if is_host_in_blocklist(host, &cfg.privacy.blocked_hosts)
        || global_network_log().is_host_blocked(host)
    {
        global_network_log().record(
            host,
            "CONNECT",
            "/",
            NetworkStatus::Blocked,
            Some("blocked by user Network Log rule".into()),
        );
        return Some("Veilcord blocked host via user Network Log blocklist");
    }
    if cfg.privacy.block_telemetry && is_blocked_telemetry_host(host) {
        global_network_log().record(
            host,
            "CONNECT",
            "/",
            NetworkStatus::Blocked,
            Some("telemetry host blocked".into()),
        );
        return Some("Veilcord blocked telemetry/Sentry host");
    }
    if cfg.veiltunnel.should_block_host(host) {
        global_network_log().record(
            host,
            "CONNECT",
            "/",
            NetworkStatus::Blocked,
            Some("VeilTunnel Tor WebRTC/UDP leak defense".into()),
        );
        return Some("VeilTunnel blocked voice/WebRTC host in Tor mode to prevent IP leak");
    }
    global_network_log().record(host, "CONNECT", "/", NetworkStatus::Allowed, None);
    None
}

/// When `cfg.privacy.scrub_upload_metadata` is enabled, scrubs EXIF/GPS/XMP/comment metadata
/// from raw JPEG/PNG/WebP/MP4 upload payloads. Returns `Some(scrubbed_bytes)` if modified.
pub fn scrub_upload_body(cfg: &Config, content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
    if !cfg.privacy.scrub_upload_metadata || body.is_empty() {
        return None;
    }
    let ct = content_type.to_ascii_lowercase();
    if ct.starts_with("image/")
        || ct.starts_with("video/")
        || ct.starts_with("application/octet-stream")
    {
        let res = metadata_scrubber::scrub_bytes(body);
        if res.was_modified() {
            return Some(res.bytes);
        }
    }
    None
}

/// When `cfg.privacy.strip_presence_activities` is true, strips `d.activities` from
/// outgoing Gateway `PRESENCE_UPDATE` (op 3) frames. Returns `true` if the frame was modified.
pub fn sanitize_gateway_send(cfg: &Config, frame: &mut Val) -> bool {
    if !cfg.privacy.strip_presence_activities {
        return false;
    }
    let op = frame.get("op").and_then(Val::as_i64);
    if op != Some(3) {
        return false;
    }
    if let Some(d) = frame.get_mut("d") {
        let has_activities = d
            .get("activities")
            .and_then(|v| match v {
                Val::List(a) => Some(!a.is_empty()),
                _ => None,
            })
            .unwrap_or(false);
        if has_activities {
            d.set("activities", Val::List(Vec::new()));
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoecord_core::veiltunnel::TunnelMode;

    #[test]
    fn blocks_stream_previews_when_enabled() {
        let mut cfg = Config::default();
        assert!(should_block_rest(&cfg, "POST", "/api/v9/streams/guild:1:2:3/preview").is_some());
        assert!(
            should_block_rest(
                &cfg,
                "POST",
                "/api/v10/streams/call:999:888/preview?version=1"
            )
            .is_some()
        );
        assert!(should_block_rest(&cfg, "GET", "/api/v9/streams/guild:1:2:3/preview").is_none());
        assert!(should_block_rest(&cfg, "POST", "/api/v9/channels/123/messages").is_none());

        cfg.privacy.block_stream_previews = false;
        assert!(should_block_rest(&cfg, "POST", "/api/v9/streams/guild:1:2:3/preview").is_none());
    }

    #[test]
    fn blocks_telemetry_rest_and_sentry_hosts() {
        let mut cfg = Config::default();
        assert!(should_block_rest(&cfg, "POST", "/api/v9/science").is_some());
        assert!(should_block_rest(&cfg, "POST", "/api/v9/metrics").is_some());
        assert!(should_block_rest(&cfg, "POST", "/api/v9/error-reporting-proxy/web").is_some());
        assert!(should_block_connect(&cfg, "o64374.ingest.sentry.io").is_some());
        assert!(should_block_connect(&cfg, "discord.com").is_none());

        cfg.privacy.block_telemetry = false;
        assert!(should_block_rest(&cfg, "POST", "/api/v9/science").is_none());
        assert!(should_block_connect(&cfg, "o64374.ingest.sentry.io").is_none());
    }

    #[test]
    fn blocks_user_defined_hosts_in_connect() {
        let mut cfg = Config::default();
        cfg.privacy.blocked_hosts.push("tracker.evil.test".into());
        assert!(should_block_connect(&cfg, "tracker.evil.test").is_some());
        assert!(should_block_connect(&cfg, "sub.tracker.evil.test:443").is_some());
        assert!(should_block_connect(&cfg, "discord.com").is_none());
    }

    #[test]
    fn scrubs_jpeg_upload_metadata_when_enabled() {
        let mut cfg = Config::default();
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0C];
        jpeg.extend_from_slice(b"ExifGPS123");
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xFF, 0xD9]);

        let scrubbed = scrub_upload_body(&cfg, "image/jpeg", &jpeg).expect("should scrub");
        assert!(!scrubbed.windows(7).any(|w| w == b"ExifGPS"));

        cfg.privacy.scrub_upload_metadata = false;
        assert!(scrub_upload_body(&cfg, "image/jpeg", &jpeg).is_none());
    }

    #[test]
    fn blocks_voice_hosts_in_tor_mode() {
        let mut cfg = Config::default();
        cfg.veiltunnel.mode = TunnelMode::Tor;
        cfg.veiltunnel.block_voice_udp_without_wg = true;
        assert!(should_block_connect(&cfg, "rotterdam123.discord.media").is_some());
        assert!(should_block_connect(&cfg, "gateway.discord.gg").is_none());
    }

    #[test]
    fn strips_presence_activities_when_configured() {
        let mut cfg = Config::default();
        cfg.privacy.strip_presence_activities = true;
        let mut frame = Val::from_json(serde_json::json!({
            "op": 3,
            "d": {
                "status": "online",
                "activities": [{"name": "Cyberpunk 2077", "type": 0}],
                "afk": false
            }
        }));
        assert!(sanitize_gateway_send(&cfg, &mut frame));
        let acts = frame.get("d").unwrap().get("activities").unwrap();
        assert_eq!(acts, &Val::List(Vec::new()));
        assert!(!sanitize_gateway_send(&cfg, &mut frame));
    }
}
