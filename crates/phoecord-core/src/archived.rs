//! Built-in plugins that are excluded from Veilcord's active plugin list (archived, not deleted).
//!
//! An archived plugin is not built into the chain's list (`phoecord_plugins::builtin`), so it is
//! not listed, has no menu entry and no `/phoecord` command; `Config::is_enabled` is `false`
//! for it whatever the file says, so no loader hook is placed for it. Its code stays compiled and
//! tested.

/// `(plugin id, why)`.
pub const ARCHIVED: &[(&str, &str)] = &[
    (
        "custom_rpc",
        "archived upstream: kept for later, not shipped now",
    ),
    (
        "fake_nitro",
        "excluded in Veilcord: paid-feature bypass (Nitro emojis, stickers, streams)",
    ),
    (
        "fake_profile_themes",
        "excluded in Veilcord: paid-feature bypass (Nitro profile themes)",
    ),
    (
        "fake_deafen",
        "excluded in Veilcord: deceptive voice state (appear deafened while still listening)",
    ),
    (
        "follow_user",
        "excluded in Veilcord: stalking / tracking (auto-follow another user across voice channels)",
    ),
    (
        "quest_master",
        "excluded in Veilcord: ban-risk / ToS abuse (auto-completing Discord Quests)",
    ),
    (
        "show_hidden_channels",
        "excluded in Veilcord: ban-risk / ToS (revealing restricted hidden channels)",
    ),
    (
        "voice_channel_log",
        "excluded in Veilcord: surveillance / tracking (logging all users' voice channel activity)",
    ),
    (
        "user_voice_show",
        "excluded in Veilcord: surveillance / tracking (tracking users' voice presence across servers)",
    ),
];

/// Why the plugin `id` is archived, if it is.
pub fn reason(id: &str) -> Option<&'static str> {
    ARCHIVED
        .iter()
        .find(|(archived, _)| *archived == id)
        .map(|(_, why)| *why)
}
