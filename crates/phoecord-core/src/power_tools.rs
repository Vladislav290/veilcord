//! Veilcord Stage 3 power-user tools (100% local, zero network calls):
//! - Plugin conflict detector & startup/RAM profiler
//! - Local-only notes & reminders store (JSON or encrypted at rest)
//! - Offline Discord GDPR data archive viewer

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// 1. Plugin Conflict Detector & Startup/RAM Profiler
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginConflict {
    pub plugin_a: &'static str,
    pub plugin_b: &'static str,
    pub surface: &'static str,
    pub reason_en: &'static str,
    pub reason_ru: &'static str,
}

const KNOWN_CONFLICTS: &[PluginConflict] = &[
    PluginConflict {
        plugin_a: "no_animations",
        plugin_b: "oneko",
        surface: "ui/animations",
        reason_en: "no_animations disables UI animations while oneko runs a continuous cursor animation.",
        reason_ru: "no_animations отключает анимации интерфейса, а oneko запускает постоянную анимацию за курсором.",
    },
    PluginConflict {
        plugin_a: "silent_typing",
        plugin_b: "typing_tweaks",
        surface: "gateway/typing",
        reason_en: "silent_typing suppresses outbound typing events while typing_tweaks customizes typing indicators.",
        reason_ru: "silent_typing подавляет отправку статуса печати, а typing_tweaks изменяет индикатор печати.",
    },
    PluginConflict {
        plugin_a: "clear_urls",
        plugin_b: "fix_spotify_embeds",
        surface: "messages/url-rewrite",
        reason_en: "Both plugins rewrite message URLs; clear_urls may strip query parameters expected by embed rewriters.",
        reason_ru: "Оба плагина переписывают ссылки в сообщениях; clear_urls может удалить параметры, нужные для эмбедов.",
    },
    PluginConflict {
        plugin_a: "hide_nitro_clutter",
        plugin_b: "experiments",
        surface: "ui/navigation",
        reason_en: "Client experiments may re-introduce Nitro/Shop panels that hide_nitro_clutter removes.",
        reason_ru: "Эксперименты клиента могут возвращать панели Nitro/Shop, которые скрывает hide_nitro_clutter.",
    },
];

/// Returns all known conflicts among the currently enabled plugin IDs.
pub fn detect_plugin_conflicts<'a, I>(enabled_ids: I) -> Vec<PluginConflict>
where
    I: IntoIterator<Item = &'a str>,
{
    let set: HashSet<&str> = enabled_ids.into_iter().collect();
    KNOWN_CONFLICTS
        .iter()
        .filter(|c| set.contains(c.plugin_a) && set.contains(c.plugin_b))
        .cloned()
        .collect()
}

/// Lightweight per-plugin startup and memory profile sample.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginProfileEntry {
    pub plugin_id: String,
    pub startup_us: u64,
    pub estimated_ram_bytes: usize,
    pub hook_count: usize,
}

/// Collects per-plugin startup duration and memory footprint estimates.
#[derive(Clone, Debug, Default)]
pub struct PluginProfiler {
    entries: BTreeMap<String, PluginProfileEntry>,
}

impl PluginProfiler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        plugin_id: impl Into<String>,
        startup_us: u64,
        estimated_ram_bytes: usize,
        hook_count: usize,
    ) {
        let id = plugin_id.into();
        self.entries.insert(
            id.clone(),
            PluginProfileEntry {
                plugin_id: id,
                startup_us,
                estimated_ram_bytes,
                hook_count,
            },
        );
    }

    pub fn total_startup_us(&self) -> u64 {
        self.entries.values().map(|e| e.startup_us).sum()
    }

    pub fn total_ram_bytes(&self) -> usize {
        self.entries.values().map(|e| e.estimated_ram_bytes).sum()
    }

    pub fn slowest_first(&self) -> Vec<PluginProfileEntry> {
        let mut v: Vec<_> = self.entries.values().cloned().collect();
        v.sort_by(|a, b| {
            b.startup_us
                .cmp(&a.startup_us)
                .then_with(|| a.plugin_id.cmp(&b.plugin_id))
        });
        v
    }

    pub fn heaviest_ram_first(&self) -> Vec<PluginProfileEntry> {
        let mut v: Vec<_> = self.entries.values().cloned().collect();
        v.sort_by(|a, b| {
            b.estimated_ram_bytes
                .cmp(&a.estimated_ram_bytes)
                .then_with(|| a.plugin_id.cmp(&b.plugin_id))
        });
        v
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// 2. Local Notes & Reminders Store (zero network calls)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNote {
    pub id: u64,
    pub title: String,
    pub body: String,
    pub created_at_unix: u64,
    pub remind_at_unix: Option<u64>,
    pub done: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNotesStore {
    next_id: u64,
    pub items: Vec<LocalNote>,
}

impl LocalNotesStore {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
        }
    }

    pub fn add(
        &mut self,
        title: impl Into<String>,
        body: impl Into<String>,
        created_at_unix: u64,
        remind_at_unix: Option<u64>,
    ) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        self.items.push(LocalNote {
            id,
            title: title.into(),
            body: body.into(),
            created_at_unix,
            remind_at_unix,
            done: false,
        });
        id
    }

    pub fn mark_done(&mut self, id: u64, done: bool) -> bool {
        if let Some(item) = self.items.iter_mut().find(|n| n.id == id) {
            item.done = done;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|n| n.id != id);
        self.items.len() != before
    }

    /// Returns all incomplete reminders whose `remind_at_unix <= now_unix`.
    pub fn due_reminders(&self, now_unix: u64) -> Vec<&LocalNote> {
        self.items
            .iter()
            .filter(|n| !n.done && n.remind_at_unix.is_some_and(|t| t <= now_unix))
            .collect()
    }

    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> Result<()> {
        let json = serde_json::to_vec(self).context("serializing local notes")?;
        let blob = crate::vault::encrypt_bytes(&json, passphrase)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::atomic::write(path, &blob)?;
        Ok(())
    }

    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self> {
        let blob = fs::read(path).with_context(|| format!("reading notes {}", path.display()))?;
        let json = crate::vault::decrypt_bytes(&blob, passphrase)?;
        serde_json::from_slice(&json).context("deserializing local notes")
    }
}

// ---------------------------------------------------------------------------
// 3. Offline Discord GDPR Data Archive Viewer (zero network calls)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveAccount {
    pub id: String,
    pub username: String,
    pub global_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMessage {
    pub id: String,
    pub channel_id: String,
    pub channel_name: String,
    pub timestamp: String,
    pub contents: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveSummary {
    pub account: Option<ArchiveAccount>,
    pub channel_count: usize,
    pub message_count: usize,
}

/// Pure offline reader for Discord's official GDPR data package directory.
#[derive(Clone, Debug, Default)]
pub struct DiscordArchiveViewer {
    pub account: Option<ArchiveAccount>,
    pub channels: BTreeMap<String, String>,
    pub messages: Vec<ArchiveMessage>,
}

impl DiscordArchiveViewer {
    /// Reads `account/user.json`, `messages/index.json`, and per-channel `messages.json` or
    /// `messages.csv` from a local Discord data package folder. Never performs network calls.
    pub fn load_from_dir(root: &Path) -> Result<Self> {
        if !root.is_dir() {
            return Err(anyhow!("archive folder does not exist: {}", root.display()));
        }
        let mut viewer = Self::default();

        let user_path = root.join("account").join("user.json");
        if user_path.is_file() {
            let raw = fs::read(&user_path)?;
            let v: serde_json::Value = serde_json::from_slice(&raw)
                .with_context(|| format!("parsing {}", user_path.display()))?;
            if let (Some(id), Some(username)) = (
                v.get("id").and_then(|x| x.as_str()),
                v.get("username").and_then(|x| x.as_str()),
            ) {
                viewer.account = Some(ArchiveAccount {
                    id: id.to_string(),
                    username: username.to_string(),
                    global_name: v
                        .get("global_name")
                        .and_then(|x| x.as_str())
                        .map(str::to_string),
                });
            }
        }

        let messages_dir = root.join("messages");
        let index_path = messages_dir.join("index.json");
        if index_path.is_file() {
            let raw = fs::read(&index_path)?;
            let map: BTreeMap<String, Option<String>> = serde_json::from_slice(&raw)
                .with_context(|| format!("parsing {}", index_path.display()))?;
            for (cid, name) in map {
                viewer.channels.insert(
                    cid.clone(),
                    name.unwrap_or_else(|| format!("channel-{cid}")),
                );
            }
        }

        if messages_dir.is_dir() {
            for entry in fs::read_dir(&messages_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let dir_name = entry.file_name().to_string_lossy().into_owned();
                let channel_id = dir_name.strip_prefix('c').unwrap_or(&dir_name).to_string();
                let channel_name = viewer
                    .channels
                    .get(&channel_id)
                    .cloned()
                    .unwrap_or_else(|| format!("channel-{channel_id}"));

                let json_file = path.join("messages.json");
                let csv_file = path.join("messages.csv");
                if json_file.is_file() {
                    let raw = fs::read(&json_file)?;
                    let rows: Vec<serde_json::Value> = serde_json::from_slice(&raw)
                        .with_context(|| format!("parsing {}", json_file.display()))?;
                    for row in rows {
                        let id = row
                            .get("ID")
                            .or_else(|| row.get("id"))
                            .and_then(|x| {
                                x.as_str()
                                    .map(str::to_string)
                                    .or_else(|| x.as_u64().map(|n| n.to_string()))
                            })
                            .unwrap_or_default();
                        let ts = row
                            .get("Timestamp")
                            .or_else(|| row.get("timestamp"))
                            .and_then(|x| x.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let contents = row
                            .get("Contents")
                            .or_else(|| row.get("contents"))
                            .and_then(|x| x.as_str())
                            .unwrap_or_default()
                            .to_string();
                        viewer.messages.push(ArchiveMessage {
                            id,
                            channel_id: channel_id.clone(),
                            channel_name: channel_name.clone(),
                            timestamp: ts,
                            contents,
                        });
                    }
                } else if csv_file.is_file() {
                    let raw = fs::read_to_string(&csv_file)?;
                    for line in raw.lines().skip(1) {
                        if let Some((id, ts, contents)) = parse_discord_csv_row(line) {
                            viewer.messages.push(ArchiveMessage {
                                id,
                                channel_id: channel_id.clone(),
                                channel_name: channel_name.clone(),
                                timestamp: ts,
                                contents,
                            });
                        }
                    }
                }
            }
        }

        Ok(viewer)
    }

    pub fn summary(&self) -> ArchiveSummary {
        ArchiveSummary {
            account: self.account.clone(),
            channel_count: self.channels.len(),
            message_count: self.messages.len(),
        }
    }

    /// Case-insensitive local full-text search across loaded archive messages.
    pub fn search(&self, query: &str, limit: usize) -> Vec<&ArchiveMessage> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.messages
            .iter()
            .filter(|m| {
                m.contents.to_ascii_lowercase().contains(&q)
                    || m.channel_name.to_ascii_lowercase().contains(&q)
            })
            .take(limit)
            .collect()
    }
}

fn parse_discord_csv_row(line: &str) -> Option<(String, String, String)> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    if fields.len() < 3 {
        return None;
    }
    Some((fields[0].clone(), fields[1].clone(), fields[2].clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn plugin_conflict_detector_and_profiler_work() {
        let conflicts =
            detect_plugin_conflicts(["no_animations", "oneko", "silent_typing", "typing_tweaks"]);
        assert_eq!(conflicts.len(), 2);
        assert!(
            conflicts
                .iter()
                .any(|c| c.plugin_a == "no_animations" && c.plugin_b == "oneko")
        );
        assert!(
            conflicts
                .iter()
                .any(|c| c.plugin_a == "silent_typing" && c.plugin_b == "typing_tweaks")
        );

        let none = detect_plugin_conflicts(["no_track", "clear_urls"]);
        assert!(none.is_empty());

        let mut prof = PluginProfiler::new();
        prof.record("no_track", 420, 12_000, 2);
        prof.record("fake_deafen", 1_500, 64_000, 4);
        prof.record("clear_urls", 800, 24_000, 1);
        assert_eq!(prof.len(), 3);
        assert_eq!(prof.total_startup_us(), 2_720);
        assert_eq!(prof.total_ram_bytes(), 100_000);
        assert_eq!(prof.slowest_first()[0].plugin_id, "fake_deafen");
        assert_eq!(prof.heaviest_ram_first()[0].plugin_id, "fake_deafen");
    }

    #[test]
    fn local_notes_store_reminders_and_encrypted_persistence() {
        let mut store = LocalNotesStore::new();
        let id1 = store.add(
            "Check Tor config",
            "Verify SOCKS5 port 9050",
            100,
            Some(200),
        );
        let id2 = store.add("Later task", "Backup settings", 100, Some(500));
        assert_eq!(store.due_reminders(250).len(), 1);
        assert_eq!(store.due_reminders(250)[0].id, id1);

        assert!(store.mark_done(id1, true));
        assert!(store.due_reminders(250).is_empty());
        assert_eq!(store.due_reminders(600).len(), 1);
        assert_eq!(store.due_reminders(600)[0].id, id2);

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("notes.veil");
        store.save_encrypted(&path, "notes-pass").unwrap();
        let loaded = LocalNotesStore::load_encrypted(&path, "notes-pass").unwrap();
        assert_eq!(loaded, store);
        assert!(LocalNotesStore::load_encrypted(&path, "bad-pass").is_err());

        assert!(store.remove(id2));
        assert_eq!(store.items.len(), 1);
    }

    #[test]
    fn offline_discord_archive_viewer_reads_json_and_csv_packages() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("account")).unwrap();
        fs::create_dir_all(root.join("messages/c111")).unwrap();
        fs::create_dir_all(root.join("messages/c222")).unwrap();

        fs::write(
            root.join("account/user.json"),
            r#"{"id":"999","username":"veiluser","global_name":"Veil User"}"#,
        )
        .unwrap();
        fs::write(
            root.join("messages/index.json"),
            r#"{"111":"DM with Bob","222":"Rust Lounge"}"#,
        )
        .unwrap();
        fs::write(
            root.join("messages/c111/messages.json"),
            r#"[{"ID":"1","Timestamp":"2026-12-01 10:00:00","Contents":"Hello from Veilcord"}]"#,
        )
        .unwrap();
        fs::write(
            root.join("messages/c222/messages.csv"),
            "ID,Timestamp,Contents,Attachments\n2,2026-12-02 12:00:00,\"Privacy, local only\",\n",
        )
        .unwrap();

        let viewer = DiscordArchiveViewer::load_from_dir(root).unwrap();
        let summary = viewer.summary();
        assert_eq!(summary.account.as_ref().unwrap().username, "veiluser");
        assert_eq!(summary.channel_count, 2);
        assert_eq!(summary.message_count, 2);

        let hits = viewer.search("veilcord", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].channel_name, "DM with Bob");

        let csv_hits = viewer.search("local only", 10);
        assert_eq!(csv_hits.len(), 1);
        assert_eq!(csv_hits[0].contents, "Privacy, local only");
    }
}
