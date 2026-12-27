//! VeilTunnel: Tor / WireGuard routing, WebRTC/UDP IP-leak prevention, sing-box config
//! generator, and Windows Firewall kill-switch command builder.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Tunnel routing mode for Veilcord.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    /// Direct connection (or manual `upstream` proxy if configured).
    #[default]
    Off,
    /// Route Discord TCP REST & Gateway through local Tor / sing-box SOCKS5 (`127.0.0.1:<port>`).
    /// Strictly blocks `*.discord.media` and voice UDP when `block_voice_udp_without_wg` is on.
    Tor,
    /// Route all Discord TCP + UDP voice/WebRTC traffic through a WireGuard TUN interface via
    /// `sing-box` + Windows Firewall kill switch blocking direct egress on physical adapters.
    WireGuard,
}

/// Persisted under `[veiltunnel]` in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VeilTunnelConfig {
    pub mode: TunnelMode,
    /// Localhost SOCKS5 port for Tor / sing-box (default 9050).
    pub socks_port: u16,
    /// WireGuard TUN interface name (used in sing-box config and Windows Firewall kill switch).
    pub wg_interface: String,
    /// Optional path to a user-provided WireGuard configuration file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wg_config_path: Option<String>,
    /// When true (default), strictly block `*.discord.media` / STUN / TURN in Tor mode.
    pub block_voice_udp_without_wg: bool,
    /// Enable Windows Firewall kill switch rules blocking direct `Discord.exe` egress in WireGuard mode.
    pub enable_kill_switch: bool,
}

impl Default for VeilTunnelConfig {
    fn default() -> Self {
        Self {
            mode: TunnelMode::Off,
            socks_port: 9050,
            wg_interface: "VeilTunnel".into(),
            wg_config_path: None,
            block_voice_udp_without_wg: true,
            enable_kill_switch: true,
        }
    }
}

/// Firewall rule name prefix so Veilcord can install and cleanly remove its own rules.
pub const KILL_SWITCH_PREFIX: &str = "Veilcord-KillSwitch";

impl VeilTunnelConfig {
    /// Returns the local SOCKS5 upstream URL to wire into the proxy when in `Tor` mode.
    pub fn upstream_proxy_url(&self) -> Option<String> {
        match self.mode {
            TunnelMode::Tor => Some(format!("socks5://127.0.0.1:{}", self.socks_port)),
            TunnelMode::Off | TunnelMode::WireGuard => None,
        }
    }

    /// Returns `true` if `host` must be blocked to prevent WebRTC / voice UDP IP leaks.
    pub fn should_block_host(&self, host: &str) -> bool {
        if self.mode != TunnelMode::Tor || !self.block_voice_udp_without_wg {
            return false;
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        h == "discord.media"
            || h.ends_with(".discord.media")
            || h.starts_with("stun.")
            || h.starts_with("turn.")
            || h.contains(".stun.")
            || h.contains(".turn.")
    }

    /// Validates ports, interface names, and required fields for the selected mode.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if self.mode == TunnelMode::Tor && self.socks_port < 1024 {
            errors.push(format!(
                "socks_port {} must be an unprivileged localhost port (>= 1024)",
                self.socks_port
            ));
        }
        if self.mode == TunnelMode::WireGuard {
            let iface = self.wg_interface.trim();
            if iface.is_empty()
                || iface.len() > 32
                || !iface
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                errors.push(format!(
                    "wg_interface '{}' must be 1..=32 ASCII letters, digits, '-' or '_'",
                    self.wg_interface
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Generates a clean `sing-box` JSON configuration for the current tunnel mode.
    pub fn generate_singbox_config(&self) -> Result<String, String> {
        if let Err(errs) = self.validate() {
            return Err(errs.join("; "));
        }
        let doc = match self.mode {
            TunnelMode::Off => {
                return Err("VeilTunnel mode is Off; no sing-box config needed".into());
            }
            TunnelMode::Tor => {
                let mut rules = vec![json!({
                    "protocol": "dns",
                    "outbound": "tor-socks"
                })];
                if self.block_voice_udp_without_wg {
                    rules.push(json!({
                        "domain_suffix": ["discord.media"],
                        "outbound": "block"
                    }));
                    rules.push(json!({
                        "network": ["udp"],
                        "outbound": "block"
                    }));
                }
                json!({
                    "log": { "level": "warn" },
                    "inbounds": [
                        {
                            "type": "socks",
                            "tag": "veilcord-in",
                            "listen": "127.0.0.1",
                            "listen_port": self.socks_port
                        }
                    ],
                    "outbounds": [
                        {
                            "type": "socks",
                            "tag": "tor-socks",
                            "server": "127.0.0.1",
                            "server_port": self.socks_port
                        },
                        {
                            "type": "block",
                            "tag": "block"
                        }
                    ],
                    "route": {
                        "rules": rules,
                        "final": "tor-socks"
                    }
                })
            }
            TunnelMode::WireGuard => {
                json!({
                    "log": { "level": "warn" },
                    "dns": {
                        "servers": [
                            {
                                "tag": "tunnel-dns",
                                "address": "https://1.1.1.1/dns-query",
                                "detour": "wireguard-out"
                            }
                        ]
                    },
                    "inbounds": [
                        {
                            "type": "tun",
                            "tag": "veilcord-tun",
                            "interface_name": self.wg_interface,
                            "inet4_address": "172.19.0.1/30",
                            "auto_route": true,
                            "strict_route": true,
                            "stack": "system"
                        }
                    ],
                    "outbounds": [
                        {
                            "type": "wireguard",
                            "tag": "wireguard-out",
                            "interface_name": self.wg_interface,
                            "config_path": self.wg_config_path.as_deref().unwrap_or("")
                        },
                        {
                            "type": "block",
                            "tag": "block"
                        }
                    ],
                    "route": {
                        "auto_detect_interface": true,
                        "final": "wireguard-out"
                    }
                })
            }
        };
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
    }

    /// Builds Windows Firewall (`netsh advfirewall firewall`) commands for a fail-closed kill switch.
    pub fn windows_kill_switch_commands(&self, discord_exe_path: &str) -> Vec<String> {
        let exe = discord_exe_path.trim().replace('"', "");
        if exe.is_empty() || !self.enable_kill_switch {
            return Vec::new();
        }
        vec![
            format!(
                r#"netsh advfirewall firewall add rule name="{KILL_SWITCH_PREFIX}-AllowLoopback" dir=out action=allow program="{exe}" remoteip=127.0.0.1/8,::1/128 enable=yes"#
            ),
            format!(
                r#"netsh advfirewall firewall add rule name="{KILL_SWITCH_PREFIX}-BlockDirectTCP" dir=out action=block program="{exe}" protocol=TCP remoteip=any enable=yes"#
            ),
            format!(
                r#"netsh advfirewall firewall add rule name="{KILL_SWITCH_PREFIX}-BlockDirectUDP" dir=out action=block program="{exe}" protocol=UDP remoteip=any enable=yes"#
            ),
        ]
    }

    /// Builds Windows Firewall commands to cleanly remove all Veilcord kill-switch rules.
    pub fn windows_kill_switch_cleanup_commands() -> Vec<String> {
        vec![
            format!(
                r#"netsh advfirewall firewall delete rule name="{KILL_SWITCH_PREFIX}-AllowLoopback""#
            ),
            format!(
                r#"netsh advfirewall firewall delete rule name="{KILL_SWITCH_PREFIX}-BlockDirectTCP""#
            ),
            format!(
                r#"netsh advfirewall firewall delete rule name="{KILL_SWITCH_PREFIX}-BlockDirectUDP""#
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_proxy_only_set_in_tor_mode() {
        let mut cfg = VeilTunnelConfig::default();
        assert_eq!(cfg.upstream_proxy_url(), None);

        cfg.mode = TunnelMode::Tor;
        cfg.socks_port = 10808;
        assert_eq!(
            cfg.upstream_proxy_url().as_deref(),
            Some("socks5://127.0.0.1:10808")
        );

        cfg.mode = TunnelMode::WireGuard;
        assert_eq!(cfg.upstream_proxy_url(), None);
    }

    #[test]
    fn tor_mode_blocks_discord_media_and_stun_to_prevent_udp_leak() {
        let cfg = VeilTunnelConfig {
            mode: TunnelMode::Tor,
            block_voice_udp_without_wg: true,
            ..Default::default()
        };
        assert!(cfg.should_block_host("frankfurt1234.discord.media"));
        assert!(cfg.should_block_host("discord.media"));
        assert!(cfg.should_block_host("stun.l.google.com"));
        assert!(cfg.should_block_host("turn.discord.gg"));
        assert!(!cfg.should_block_host("discord.com"));
        assert!(!cfg.should_block_host("gateway.discord.gg"));
        assert!(!cfg.should_block_host("cdn.discordapp.com"));

        let wg = VeilTunnelConfig {
            mode: TunnelMode::WireGuard,
            ..cfg
        };
        assert!(!wg.should_block_host("frankfurt1234.discord.media"));
    }

    #[test]
    fn validation_catches_bad_port_and_interface_names() {
        let bad_tor = VeilTunnelConfig {
            mode: TunnelMode::Tor,
            socks_port: 80,
            ..Default::default()
        };
        assert!(bad_tor.validate().is_err());

        let bad_wg = VeilTunnelConfig {
            mode: TunnelMode::WireGuard,
            wg_interface: "bad name; rm -rf".into(),
            ..Default::default()
        };
        assert!(bad_wg.validate().is_err());

        let good_wg = VeilTunnelConfig {
            mode: TunnelMode::WireGuard,
            wg_interface: "VeilTunnel0".into(),
            ..Default::default()
        };
        assert!(good_wg.validate().is_ok());
    }

    #[test]
    fn singbox_config_generation_for_tor_and_wireguard() {
        let off = VeilTunnelConfig::default();
        assert!(off.generate_singbox_config().is_err());

        let tor = VeilTunnelConfig {
            mode: TunnelMode::Tor,
            socks_port: 9050,
            block_voice_udp_without_wg: true,
            ..Default::default()
        };
        let tor_json = tor.generate_singbox_config().unwrap();
        let v: serde_json::Value = serde_json::from_str(&tor_json).unwrap();
        assert_eq!(v["outbounds"][0]["server_port"], 9050);
        assert!(tor_json.contains("discord.media"));
        assert!(tor_json.contains("udp"));

        let wg = VeilTunnelConfig {
            mode: TunnelMode::WireGuard,
            wg_interface: "VeilWG".into(),
            ..Default::default()
        };
        let wg_json = wg.generate_singbox_config().unwrap();
        let v2: serde_json::Value = serde_json::from_str(&wg_json).unwrap();
        assert_eq!(v2["inbounds"][0]["type"], "tun");
        assert_eq!(v2["inbounds"][0]["interface_name"], "VeilWG");
    }

    #[test]
    fn windows_kill_switch_commands_block_direct_tcp_and_udp() {
        let cfg = VeilTunnelConfig {
            mode: TunnelMode::WireGuard,
            enable_kill_switch: true,
            ..Default::default()
        };
        let cmds = cfg.windows_kill_switch_commands(r"C:\DiscordPhoenix\Discord.exe");
        assert_eq!(cmds.len(), 3);
        assert!(cmds[0].contains("AllowLoopback") && cmds[0].contains("127.0.0.1/8"));
        assert!(cmds[1].contains("BlockDirectTCP") && cmds[1].contains("protocol=TCP"));
        assert!(cmds[2].contains("BlockDirectUDP") && cmds[2].contains("protocol=UDP"));

        let cleanup = VeilTunnelConfig::windows_kill_switch_cleanup_commands();
        assert_eq!(cleanup.len(), 3);
        assert!(cleanup.iter().all(|c| c.contains("delete rule")));
    }
}
