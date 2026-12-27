//! Veilcord core privacy protections:
//! - Token leak redaction for logs, error reports, and exported configs
//! - 100% local URL homograph, punycode, and lookalike phishing guard (zero network calls)
//! - Privacy Center settings & presets (Standard / Private / Maximum) with diff preview and reset

use crate::veiltunnel::TunnelMode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Placeholder used when a Discord token is scrubbed from text.
pub const REDACTED_TOKEN: &str = "[REDACTED_TOKEN]";

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx >= bytes.len() {
        return true;
    }
    !is_token_char(bytes[idx])
}

/// Checks whether a byte slice starting at `start` matches a Discord MFA token
/// (`mfa.<80+ base64url chars>`), returning the exclusive end offset if matched.
fn match_mfa_token(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && !is_boundary(bytes, start - 1) {
        return None;
    }
    let rest = bytes.get(start..)?;
    if !rest.starts_with(b"mfa.") {
        return None;
    }
    let mut end = start + 4;
    while end < bytes.len() && is_token_char(bytes[end]) {
        end += 1;
    }
    if end - (start + 4) >= 80 && is_boundary(bytes, end) {
        Some(end)
    } else {
        None
    }
}

/// Checks whether a byte slice starting at `start` matches a standard Discord user/bot token
/// (`<24..=28 base64url>.<6..=7 base64url>.<27..=40 base64url>`), returning the exclusive end.
fn match_standard_token(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && !is_boundary(bytes, start - 1) {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && is_token_char(bytes[i]) {
        i += 1;
    }
    let p1 = i - start;
    if !(24..=32).contains(&p1) || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let p2_start = i;
    while i < bytes.len() && is_token_char(bytes[i]) {
        i += 1;
    }
    let p2 = i - p2_start;
    if !(6..=7).contains(&p2) || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let p3_start = i;
    while i < bytes.len() && is_token_char(bytes[i]) {
        i += 1;
    }
    let p3 = i - p3_start;
    if !(27..=40).contains(&p3) || !is_boundary(bytes, i) {
        return None;
    }
    Some(i)
}

/// Redacts Discord user tokens, MFA tokens, and `Authorization:` header values from `input`.
pub fn redact_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if (i == 0 || bytes[i - 1] == b'\n' || bytes[i - 1] == b'\r' || bytes[i - 1] == b' ')
            && bytes.len() - i >= 14
            && bytes[i..i + 14].eq_ignore_ascii_case(b"authorization:")
        {
            out.push_str(&input[i..i + 14]);
            i += 14;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                out.push(bytes[i] as char);
                i += 1;
            }
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'\r' && bytes[i] != b'\n' {
                i += 1;
            }
            let val = input[val_start..i].trim();
            if val.is_empty() || val == REDACTED_TOKEN {
                out.push_str(&input[val_start..i]);
            } else {
                out.push_str(REDACTED_TOKEN);
            }
            continue;
        }

        if let Some(end) = match_mfa_token(bytes, i).or_else(|| match_standard_token(bytes, i)) {
            out.push_str(REDACTED_TOKEN);
            i = end;
            continue;
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Returns `true` if `input` appears to contain a Discord token or non-redacted `Authorization:` header.
pub fn contains_token(input: &str) -> bool {
    redact_tokens(input) != input
}

// ---------------------------------------------------------------------------
// Local Link & Homograph Guard (100% offline, zero external requests)
// ---------------------------------------------------------------------------

/// Risk category detected by [`analyze_url`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkRisk {
    /// Domain contains an internationalized punycode label (`xn--`).
    Punycode,
    /// Domain mixes non-ASCII homoglyphs (e.g. Cyrillic/Greek lookalikes) with Latin or brand names.
    MixedScriptHomograph,
    /// Domain looks like an impersonation of Discord or Steam (e.g. `dlscord.com`, `discord-nitro.xyz`).
    LookalikeBrandDomain,
}

/// Result of analyzing a URL locally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReport {
    pub raw_url: String,
    pub host: String,
    pub normalized_host: String,
    pub risks: Vec<LinkRisk>,
    pub safe: bool,
    pub warning: Option<String>,
}

const OFFICIAL_DOMAINS: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "discord.gift",
    "discord.media",
    "discordapp.net",
    "discordstatus.com",
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "s.team",
];

fn is_official_domain(ascii_host: &str) -> bool {
    OFFICIAL_DOMAINS
        .iter()
        .any(|d| ascii_host == *d || ascii_host.ends_with(&format!(".{d}")))
}

/// Maps common Cyrillic and Greek confusable characters to their Latin ASCII lookalikes.
fn confusable_to_ascii(c: char) -> Option<char> {
    match c {
        'а' | 'А' => Some('a'),
        'е' | 'Е' => Some('e'),
        'і' | 'І' | 'ї' | 'Ї' => Some('i'),
        'о' | 'О' => Some('o'),
        'р' | 'Р' => Some('p'),
        'с' | 'С' => Some('c'),
        'у' | 'У' => Some('y'),
        'х' | 'Х' => Some('x'),
        'ѕ' | 'Ѕ' => Some('s'),
        'ј' | 'Ј' => Some('j'),
        'к' | 'К' => Some('k'),
        'м' | 'М' => Some('m'),
        'т' | 'Т' => Some('t'),
        'н' | 'Н' => Some('h'),
        'в' | 'В' => Some('b'),
        'α' | 'Α' => Some('a'),
        'ε' | 'Ε' => Some('e'),
        'ι' | 'Ι' => Some('i'),
        'ο' | 'Ο' => Some('o'),
        'ρ' | 'Ρ' => Some('p'),
        'κ' | 'Κ' => Some('k'),
        'ν' | 'Ν' => Some('v'),
        'τ' | 'Τ' => Some('t'),
        'υ' | 'Υ' => Some('u'),
        'χ' | 'Χ' => Some('x'),
        _ => None,
    }
}

fn extract_host(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if host_port.starts_with('[') {
        host_port.to_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_lowercase()
    }
}

fn skeleton(host: &str) -> String {
    host.replace("rn", "m")
        .replace('0', "o")
        .replace('1', "l")
        .replace("dlscord", "discord")
        .replace("discorcl", "discord")
        .replace("discrod", "discord")
        .replace("dicsord", "discord")
        .replace("stean", "steam")
}

/// Analyzes a URL purely locally (zero network requests) for punycode, mixed-script homographs,
/// and lookalike Discord/Steam phishing domains.
pub fn analyze_url(url: &str) -> LinkReport {
    let host = extract_host(url);
    let mut risks = Vec::new();

    if host.split('.').any(|label| label.starts_with("xn--")) {
        risks.push(LinkRisk::Punycode);
    }

    let mut has_ascii_latin = false;
    let mut has_confusable = false;
    let mut normalized = String::with_capacity(host.len());
    for ch in host.chars() {
        if ch.is_ascii_alphabetic() {
            has_ascii_latin = true;
            normalized.push(ch);
        } else if let Some(mapped) = confusable_to_ascii(ch) {
            has_confusable = true;
            normalized.push(mapped);
        } else {
            normalized.push(ch);
        }
    }

    if has_confusable && (has_ascii_latin || is_official_domain(&normalized)) {
        risks.push(LinkRisk::MixedScriptHomograph);
    }

    if !is_official_domain(&host) {
        let sk = skeleton(&normalized);
        let looks_like_discord = sk.contains("discord")
            || is_official_domain(&normalized)
            || sk.contains("nitro-gift")
            || sk.contains("nitrogift");
        let looks_like_steam = sk.contains("steampowered")
            || sk.contains("steamcommunity")
            || sk.contains("steamgift");
        if looks_like_discord || looks_like_steam {
            risks.push(LinkRisk::LookalikeBrandDomain);
        }
    }

    let safe = risks.is_empty();
    let warning = if safe {
        None
    } else {
        Some(format!(
            "Suspicious link host '{host}' (normalized: '{normalized}'): {risks:?}"
        ))
    };

    LinkReport {
        raw_url: url.to_string(),
        host,
        normalized_host: normalized,
        risks,
        safe,
        warning,
    }
}

// ---------------------------------------------------------------------------
// Privacy Center Settings & Presets
// ---------------------------------------------------------------------------

/// High-level privacy preset selectable in Veilcord's Privacy Center.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyPreset {
    Standard,
    Private,
    Maximum,
}

/// Persisted under `[privacy]` in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacySettings {
    /// Block `POST /api/v*/streams/*/preview` so screen-share thumbnails are never uploaded.
    pub block_stream_previews: bool,
    /// Block Discord analytics, metrics, crash reports, and Sentry hosts at the proxy layer.
    pub block_telemetry: bool,
    /// Strip `activities` (games/apps/Spotify) from outgoing Gateway `PRESENCE_UPDATE` frames.
    pub strip_presence_activities: bool,
    /// Scrub Discord tokens from logs, error reports, and exported configs.
    pub redact_tokens: bool,
    /// Enable the 100% local punycode / homograph / phishing URL guard.
    pub link_homograph_guard: bool,
    /// Hide Nitro/Shop/Quests visual clutter in the Discord UI.
    pub hide_nitro_clutter: bool,
    /// Low-Overhead / Stream Performance Mode: disables heavy animations and visual clutter.
    pub performance_mode: bool,
    /// Respect reduced-motion preference in Veilcord's Material 3 UI transitions.
    pub reduced_motion: bool,
    /// Strip EXIF/GPS/XMP/comment/user-data metadata from outgoing photo/video uploads.
    pub scrub_upload_metadata: bool,
    /// Global hotkey string for the Panic button (e.g. `Ctrl+Shift+Alt+P`).
    pub panic_hotkey: String,
    /// Screen-share hide mode: redacts DMs, server names, emails, and private channels.
    pub screen_share_hide: bool,
    /// User-defined hosts blocked at the local proxy layer (from Network Log Block button).
    pub blocked_hosts: Vec<String>,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self::for_preset(PrivacyPreset::Standard)
    }
}

impl PrivacySettings {
    pub fn for_preset(preset: PrivacyPreset) -> Self {
        match preset {
            PrivacyPreset::Standard => Self {
                block_stream_previews: true,
                block_telemetry: true,
                strip_presence_activities: false,
                redact_tokens: true,
                link_homograph_guard: true,
                hide_nitro_clutter: true,
                performance_mode: false,
                reduced_motion: false,
                scrub_upload_metadata: true,
                panic_hotkey: "Ctrl+Shift+Alt+P".to_string(),
                screen_share_hide: false,
                blocked_hosts: Vec::new(),
            },
            PrivacyPreset::Private => Self {
                block_stream_previews: true,
                block_telemetry: true,
                strip_presence_activities: true,
                redact_tokens: true,
                link_homograph_guard: true,
                hide_nitro_clutter: true,
                performance_mode: false,
                reduced_motion: false,
                scrub_upload_metadata: true,
                panic_hotkey: "Ctrl+Shift+Alt+P".to_string(),
                screen_share_hide: false,
                blocked_hosts: Vec::new(),
            },
            PrivacyPreset::Maximum => Self {
                block_stream_previews: true,
                block_telemetry: true,
                strip_presence_activities: true,
                redact_tokens: true,
                link_homograph_guard: true,
                hide_nitro_clutter: true,
                performance_mode: true,
                reduced_motion: true,
                scrub_upload_metadata: true,
                panic_hotkey: "Ctrl+Shift+Alt+P".to_string(),
                screen_share_hide: false,
                blocked_hosts: Vec::new(),
            },
        }
    }

    pub fn reset_to_standard() -> Self {
        Self::for_preset(PrivacyPreset::Standard)
    }
}

/// Recommended plugins & tunnel mode paired with a [`PrivacyPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetBundle {
    pub preset: PrivacyPreset,
    pub privacy: PrivacySettings,
    pub enable_plugins: &'static [&'static str],
    pub recommended_tunnel: TunnelMode,
}

pub fn preset_bundle(preset: PrivacyPreset) -> PresetBundle {
    match preset {
        PrivacyPreset::Standard => PresetBundle {
            preset,
            privacy: PrivacySettings::for_preset(preset),
            enable_plugins: &["no_track", "hide_nitro_clutter"],
            recommended_tunnel: TunnelMode::Off,
        },
        PrivacyPreset::Private => PresetBundle {
            preset,
            privacy: PrivacySettings::for_preset(preset),
            enable_plugins: &[
                "no_track",
                "hide_nitro_clutter",
                "clear_urls",
                "anonymise_file_names",
                "silent_typing",
            ],
            recommended_tunnel: TunnelMode::Off,
        },
        PrivacyPreset::Maximum => PresetBundle {
            preset,
            privacy: PrivacySettings::for_preset(preset),
            enable_plugins: &[
                "no_track",
                "hide_nitro_clutter",
                "clear_urls",
                "anonymise_file_names",
                "silent_typing",
                "no_animations",
                "no_typing_animation",
            ],
            recommended_tunnel: TunnelMode::Tor,
        },
    }
}

/// One field difference between two [`PrivacySettings`] states, for Privacy Center preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingChange {
    pub field: &'static str,
    pub from: bool,
    pub to: bool,
}

pub fn diff_settings(current: &PrivacySettings, target: &PrivacySettings) -> Vec<SettingChange> {
    let pairs = [
        (
            "block_stream_previews",
            current.block_stream_previews,
            target.block_stream_previews,
        ),
        (
            "block_telemetry",
            current.block_telemetry,
            target.block_telemetry,
        ),
        (
            "strip_presence_activities",
            current.strip_presence_activities,
            target.strip_presence_activities,
        ),
        ("redact_tokens", current.redact_tokens, target.redact_tokens),
        (
            "link_homograph_guard",
            current.link_homograph_guard,
            target.link_homograph_guard,
        ),
        (
            "hide_nitro_clutter",
            current.hide_nitro_clutter,
            target.hide_nitro_clutter,
        ),
        (
            "performance_mode",
            current.performance_mode,
            target.performance_mode,
        ),
        (
            "reduced_motion",
            current.reduced_motion,
            target.reduced_motion,
        ),
    ];
    pairs
        .into_iter()
        .filter(|(_, from, to)| from != to)
        .map(|(field, from, to)| SettingChange { field, from, to })
        .collect()
}

// ---------------------------------------------------------------------------
// Panic Button Hotkey & Screen-Share Hide Mode
// ---------------------------------------------------------------------------

/// Runtime state for Veilcord's Panic hotkey and Screen-Share Hide mode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PanicState {
    pub panic_active: bool,
    pub screen_share_hide: bool,
    pub hotkey: String,
}

impl PanicState {
    pub fn from_settings(settings: &PrivacySettings) -> Self {
        Self {
            panic_active: false,
            screen_share_hide: settings.screen_share_hide,
            hotkey: settings.panic_hotkey.clone(),
        }
    }

    /// Toggles the Panic button state and returns the new active status.
    pub fn toggle_panic(&mut self) -> bool {
        self.panic_active = !self.panic_active;
        self.panic_active
    }

    /// Returns `true` when either Panic mode or Screen-Share Hide mode is active.
    pub fn is_masking_active(&self) -> bool {
        self.panic_active || self.screen_share_hide
    }
}

/// Redaction helper for DMs, server names, emails, and private channels when Panic or
/// Screen-Share Hide is active.
pub struct ScreenShareMask;

impl ScreenShareMask {
    pub fn mask_dm_name(name: &str, active: bool) -> String {
        if !active {
            return name.to_string();
        }
        "[Hidden DM]".to_string()
    }

    pub fn mask_server_name(name: &str, active: bool) -> String {
        if !active {
            return name.to_string();
        }
        "[Hidden Server]".to_string()
    }

    pub fn mask_private_channel(name: &str, active: bool) -> String {
        if !active {
            return name.to_string();
        }
        "[private-channel]".to_string()
    }

    /// Masks email addresses in text (e.g. `alice@example.com` -> `[redacted-email]`).
    pub fn mask_emails(text: &str, active: bool) -> String {
        if !active {
            return text.to_string();
        }
        let mut out = Vec::new();
        for token in text.split_whitespace() {
            if let Some((local, domain)) = token.split_once('@')
                && !local.is_empty()
                && domain.contains('.')
                && domain.len() >= 3
            {
                out.push("[redacted-email]");
            } else {
                out.push(token);
            }
        }
        out.join(" ")
    }
}

// ---------------------------------------------------------------------------
// Interactive Network Log (thread-safe ring buffer + runtime block list)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkStatus {
    Allowed,
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLogEntry {
    pub timestamp_unix: u64,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: NetworkStatus,
    pub reason: Option<String>,
}

#[derive(Debug)]
struct NetworkLogInner {
    capacity: usize,
    entries: VecDeque<NetworkLogEntry>,
    blocked_hosts: BTreeSet<String>,
}

/// Thread-safe ring buffer of recent proxy/gateway network activity with runtime host blocking.
#[derive(Clone, Debug)]
pub struct NetworkLog {
    inner: Arc<Mutex<NetworkLogInner>>,
}

impl NetworkLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(NetworkLogInner {
                capacity: capacity.max(1),
                entries: VecDeque::with_capacity(capacity.min(256)),
                blocked_hosts: BTreeSet::new(),
            })),
        }
    }

    pub fn record(
        &self,
        host: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
        status: NetworkStatus,
        reason: Option<String>,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.entries.len() >= guard.capacity {
            guard.entries.pop_front();
        }
        guard.entries.push_back(NetworkLogEntry {
            timestamp_unix: now,
            host: host.into().to_ascii_lowercase(),
            method: method.into(),
            path: path.into(),
            status,
            reason,
        });
    }

    /// Returns up to `limit` most recent entries (newest first).
    pub fn recent(&self, limit: usize) -> Vec<NetworkLogEntry> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.entries.iter().rev().take(limit).cloned().collect()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.entries.clear();
    }

    pub fn block_host(&self, host: &str) -> bool {
        let clean = normalize_host(host);
        if clean.is_empty() {
            return false;
        }
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.blocked_hosts.insert(clean)
    }

    pub fn unblock_host(&self, host: &str) -> bool {
        let clean = normalize_host(host);
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.blocked_hosts.remove(&clean)
    }

    pub fn is_host_blocked(&self, host: &str) -> bool {
        let clean = normalize_host(host);
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .blocked_hosts
            .iter()
            .any(|b| clean == *b || clean.ends_with(&format!(".{b}")))
    }

    pub fn blocked_hosts(&self) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.blocked_hosts.iter().cloned().collect()
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Checks if `host` matches any entry in a user-configured `blocked_hosts` list.
pub fn is_host_in_blocklist(host: &str, blocked_hosts: &[String]) -> bool {
    let clean = normalize_host(host);
    if clean.is_empty() {
        return false;
    }
    blocked_hosts.iter().any(|entry| {
        let b = normalize_host(entry);
        !b.is_empty() && (clean == b || clean.ends_with(&format!(".{b}")))
    })
}

/// Process-wide shared Network Log ring buffer (capacity 512).
pub fn global_network_log() -> &'static NetworkLog {
    static LOG: OnceLock<NetworkLog> = OnceLock::new();
    LOG.get_or_init(|| NetworkLog::new(512))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_standard_and_mfa_tokens_and_auth_headers() {
        let dummy_std =
            "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA1Ng.AbCdEf.0123456789abcdefghijklmnopqrstuvwxyz";
        let dummy_mfa = format!("mfa.{}", "A".repeat(84));
        let log = format!(
            "connected with token {dummy_std} and backup {dummy_mfa}\nAuthorization: Bot {dummy_std}\nnormal text"
        );
        assert!(contains_token(&log));
        let scrubbed = redact_tokens(&log);
        assert!(!scrubbed.contains(dummy_std), "{scrubbed}");
        assert!(!scrubbed.contains(&dummy_mfa), "{scrubbed}");
        assert!(scrubbed.contains("Authorization: [REDACTED_TOKEN]"));
        assert!(scrubbed.contains("normal text"));
        assert_eq!(redact_tokens(&scrubbed), scrubbed);
    }

    #[test]
    fn does_not_redact_ordinary_text_or_urls() {
        let safe = "GET https://discord.com/channels/123456789012345678/987654321098765432 ok";
        assert!(!contains_token(safe));
        assert_eq!(redact_tokens(safe), safe);
    }

    #[test]
    fn homograph_guard_flags_punycode_cyrillic_and_lookalikes() {
        let r1 = analyze_url("https://d\u{0456}scord.com/login");
        assert!(!r1.safe);
        assert!(r1.risks.contains(&LinkRisk::MixedScriptHomograph));
        assert!(r1.risks.contains(&LinkRisk::LookalikeBrandDomain));
        assert_eq!(r1.normalized_host, "discord.com");

        let r2 = analyze_url("https://xn--dscord-3va.com/gift");
        assert!(!r2.safe);
        assert!(r2.risks.contains(&LinkRisk::Punycode));

        let r3 = analyze_url("https://dlscord.com/nitro");
        assert!(!r3.safe);
        assert!(r3.risks.contains(&LinkRisk::LookalikeBrandDomain));

        let r4 = analyze_url("https://steamcornmunity.com/tradeoffer");
        assert!(!r4.safe);
        assert!(r4.risks.contains(&LinkRisk::LookalikeBrandDomain));

        let r5 = analyze_url("https://discord.com@disc0rd-gift.xyz/claim");
        assert!(!r5.safe);
        assert_eq!(r5.host, "disc0rd-gift.xyz");
        assert!(r5.risks.contains(&LinkRisk::LookalikeBrandDomain));
    }

    #[test]
    fn homograph_guard_allows_legitimate_official_domains() {
        for url in [
            "https://discord.com/channels/@me",
            "https://cdn.discordapp.com/attachments/1/2/a.png",
            "https://discord.gg/rust",
            "https://steamcommunity.com/id/example",
            "https://store.steampowered.com/app/10",
            "https://github.com/Vladislav290/veilcord",
        ] {
            let r = analyze_url(url);
            assert!(r.safe, "{url} should be safe, got {:?}", r.risks);
            assert!(r.warning.is_none());
        }
    }

    #[test]
    fn privacy_presets_diff_and_reset_work() {
        let std = PrivacySettings::for_preset(PrivacyPreset::Standard);
        let priv_ = PrivacySettings::for_preset(PrivacyPreset::Private);
        let max = PrivacySettings::for_preset(PrivacyPreset::Maximum);

        assert!(std.block_stream_previews);
        assert!(std.block_telemetry);
        assert!(!std.strip_presence_activities);
        assert!(priv_.strip_presence_activities);
        assert!(max.performance_mode);
        assert!(max.reduced_motion);

        let diff = diff_settings(&std, &max);
        assert_eq!(diff.len(), 3);
        assert!(
            diff.iter()
                .any(|c| c.field == "strip_presence_activities" && !c.from && c.to)
        );
        assert!(
            diff.iter()
                .any(|c| c.field == "performance_mode" && !c.from && c.to)
        );
        assert!(
            diff.iter()
                .any(|c| c.field == "reduced_motion" && !c.from && c.to)
        );

        assert_eq!(PrivacySettings::reset_to_standard(), std);
        assert!(diff_settings(&std, &PrivacySettings::reset_to_standard()).is_empty());
        assert_eq!(
            preset_bundle(PrivacyPreset::Maximum).recommended_tunnel,
            TunnelMode::Tor
        );
    }

    #[test]
    fn panic_state_and_screen_share_mask_redact_sensitive_ui() {
        let mut settings = PrivacySettings::default();
        assert_eq!(settings.panic_hotkey, "Ctrl+Shift+Alt+P");
        assert!(!settings.screen_share_hide);
        assert!(settings.scrub_upload_metadata);

        let mut panic = PanicState::from_settings(&settings);
        assert!(!panic.is_masking_active());
        assert_eq!(
            ScreenShareMask::mask_dm_name("Alice", panic.is_masking_active()),
            "Alice"
        );

        assert!(panic.toggle_panic());
        assert!(panic.is_masking_active());
        assert_eq!(
            ScreenShareMask::mask_dm_name("Alice", panic.is_masking_active()),
            "[Hidden DM]"
        );
        assert_eq!(
            ScreenShareMask::mask_server_name("Private Guild", true),
            "[Hidden Server]"
        );
        assert_eq!(
            ScreenShareMask::mask_private_channel("secrets", true),
            "[private-channel]"
        );
        assert_eq!(
            ScreenShareMask::mask_emails("Contact user@example.com today", true),
            "Contact [redacted-email] today"
        );

        assert!(!panic.toggle_panic());
        settings.screen_share_hide = true;
        let panic2 = PanicState::from_settings(&settings);
        assert!(panic2.is_masking_active());
    }

    #[test]
    fn network_log_ring_buffer_and_blocklist_work() {
        let log = NetworkLog::new(3);
        log.record(
            "discord.com",
            "GET",
            "/api/v9/users/@me",
            NetworkStatus::Allowed,
            None,
        );
        log.record(
            "sentry.io",
            "POST",
            "/api/1/envelope",
            NetworkStatus::Blocked,
            Some("telemetry".into()),
        );
        log.record(
            "cdn.discordapp.com",
            "GET",
            "/a.png",
            NetworkStatus::Allowed,
            None,
        );
        log.record(
            "tracker.example.com",
            "POST",
            "/ping",
            NetworkStatus::Blocked,
            Some("user".into()),
        );

        // Ring buffer capacity = 3 -> oldest dropped, newest first
        let recent = log.recent(10);
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].host, "tracker.example.com");
        assert_eq!(recent[2].host, "sentry.io");

        assert!(log.block_host("tracker.example.com"));
        assert!(log.is_host_blocked("tracker.example.com"));
        assert!(log.is_host_blocked("sub.tracker.example.com:443"));
        assert!(!log.is_host_blocked("discord.com"));

        assert!(log.unblock_host("tracker.example.com"));
        assert!(!log.is_host_blocked("tracker.example.com"));

        assert!(is_host_in_blocklist(
            "sub.ads.example.net:443",
            &["ads.example.net".into()]
        ));
        assert!(!is_host_in_blocklist(
            "discord.com",
            &["ads.example.net".into()]
        ));
    }
}
