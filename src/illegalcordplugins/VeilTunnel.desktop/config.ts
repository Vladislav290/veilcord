/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Pure helpers: no electron or fs imports, so the tests can load this file directly.

export const TUN_NAME = "VeilTun";
export const TUN_ADDRESS = "172.19.77.1";
const TUN_ADDRESS_V6 = "fdfe:dcba:7711::1";

export type Route = "tor" | "vpn";
export type BridgeMode = "none" | "snowflake" | "obfs4" | "custom";

export interface Ports {
    core: number;
    torSocks: number;
    torControl: number;
}

export interface WireGuardPeer {
    address: string;
    port: number;
    publicKey: string;
    presharedKey?: string;
    allowedIps: string[];
    keepalive?: number;
}

export interface WireGuardConfig {
    privateKey: string;
    addresses: string[];
    dns: string;
    mtu?: number;
    peers: WireGuardPeer[];
}

const KEY = /^[A-Za-z0-9+/]{43}=$/;
const CIDR = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[\da-fA-F:.]*:[\da-fA-F:.]*)(?:\/\d{1,3})?$/;

function toCidrList(value: string, field: string): string[] {
    const items = value.split(",").map(item => item.trim()).filter(Boolean);
    for (const item of items) if (!CIDR.test(item)) throw new Error(`${field}: неверный адрес ${item}`);
    return items.map(item => item.includes("/") ? item : `${item}/${item.includes(":") ? 128 : 32}`);
}

function toKey(value: string | undefined, field: string): string {
    if (!value || !KEY.test(value)) throw new Error(`${field}: неверный ключ`);
    return value;
}

function toInt(value: string, field: string, min: number, max: number): number {
    const number = Number(value);
    if (!Number.isInteger(number) || number < min || number > max) throw new Error(`${field}: неверное число`);
    return number;
}

function toEndpoint(value: string | undefined): { address: string; port: number; } {
    const match = /^(?:\[([\da-fA-F:.]+)\]|([\w.-]+)):(\d{1,5})$/.exec(value ?? "");
    if (!match) throw new Error("Endpoint: нужен адрес вида host:port");
    return { address: match[1] ?? match[2], port: toInt(match[3], "Endpoint", 1, 65535) };
}

export function parseWireGuard(text: string): WireGuardConfig {
    if (text.length > 16_384) throw new Error("Файл слишком большой");
    const sections: { name: string; values: Map<string, string>; }[] = [];

    for (const raw of text.split(/\r?\n/)) {
        const line = raw.replace(/[#;].*$/, "").trim();
        if (!line) continue;
        const header = /^\[(\w+)\]$/.exec(line);
        if (header) {
            sections.push({ name: header[1].toLowerCase(), values: new Map() });
            continue;
        }
        const split = line.indexOf("=");
        const current = sections.at(-1);
        if (split < 1 || !current) throw new Error("Это не похоже на файл WireGuard");
        const key = line.slice(0, split).trim().toLowerCase();
        const value = line.slice(split + 1).trim();
        const previous = current.values.get(key);
        current.values.set(key, previous ? `${previous},${value}` : value);
    }

    const iface = sections.find(section => section.name === "interface")?.values;
    const peers = sections.filter(section => section.name === "peer");
    if (!iface || !peers.length) throw new Error("Нужны разделы [Interface] и [Peer]");
    // AmneziaWG packets differ from plain WireGuard, so the handshake would never finish.
    if (["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"].some(key => iface.has(key)))
        throw new Error("Это файл AmneziaWG. Нужен обычный WireGuard");

    const addresses = toCidrList(iface.get("address") ?? "", "Address");
    if (!addresses.length) throw new Error("Address: не указан");
    const mtu = iface.get("mtu");

    return {
        privateKey: toKey(iface.get("privatekey"), "PrivateKey"),
        addresses,
        // The provider's own resolver, since many VPN servers refuse any other. Search domains are skipped.
        dns: iface.get("dns")?.split(",").map(item => item.trim()).find(item => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(item)) ?? "1.1.1.1",
        mtu: mtu ? toInt(mtu, "MTU", 576, 9000) : undefined,
        peers: peers.map(({ values }) => {
            const allowedIps = toCidrList(values.get("allowedips") ?? "0.0.0.0/0, ::/0", "AllowedIPs");
            const keepalive = values.get("persistentkeepalive");
            const psk = values.get("presharedkey");
            return {
                ...toEndpoint(values.get("endpoint")),
                publicKey: toKey(values.get("publickey"), "PublicKey"),
                presharedKey: psk ? toKey(psk, "PresharedKey") : undefined,
                allowedIps,
                keepalive: keepalive && keepalive !== "off" ? toInt(keepalive, "PersistentKeepalive", 0, 65535) : undefined,
            };
        }),
    };
}

/** User-level node. Every Discord connection enters here, and UDP never falls back to a direct route. */
export function buildCoreConfig(route: Route, ports: Ports, vpn: WireGuardConfig | null) {
    if (route === "vpn" && !vpn) throw new Error("Не выбран профиль VPN");
    const hasV6 = vpn?.addresses.some(address => address.includes(":")) ?? false;

    return {
        log: { level: "warn" },
        dns: {
            servers: [
                { type: "local", tag: "local" },
                ...(route === "vpn" ? [{ type: "udp", tag: "vpn-dns", server: vpn!.dns, detour: "vpn" }] : []),
            ],
            final: route === "vpn" ? "vpn-dns" : "local",
        },
        inbounds: [{ type: "mixed", tag: "in", listen: "127.0.0.1", listen_port: ports.core }],
        outbounds: [
            { type: "direct", tag: "direct" },
            { type: "socks", tag: "tor", server: "127.0.0.1", server_port: ports.torSocks, version: "5" },
        ],
        endpoints: vpn ? [{
            type: "wireguard",
            tag: "vpn",
            system: false,
            mtu: vpn.mtu ?? 1408,
            address: vpn.addresses,
            private_key: vpn.privateKey,
            // Only used for the VPN server's own hostname.
            domain_resolver: "local",
            peers: vpn.peers.map(peer => ({
                address: peer.address,
                port: peer.port,
                public_key: peer.publicKey,
                pre_shared_key: peer.presharedKey,
                allowed_ips: peer.allowedIps,
                persistent_keepalive_interval: peer.keepalive ?? 25,
            })),
        }] : [],
        route: {
            // No auto_detect_interface: binding to an adapter without IPv6 breaks the WireGuard socket.
            // It is not needed either, because the TUN sends this process out directly.
            default_domain_resolver: "local",
            rules: [
                ...(vpn ? [] : [{ network: "udp", action: "reject" }]),
                ...(vpn && !hasV6 ? [{ network: "udp", ip_version: 6, action: "reject" }] : []),
                ...(vpn ? [{ network: "udp", action: "route", outbound: "vpn" }] : []),
                // Names must be resolved at the far end, never by this computer.
                ...(route === "vpn" ? [{ action: "resolve", server: "vpn-dns", strategy: hasV6 ? "prefer_ipv4" : "ipv4_only" }] : []),
            ],
            final: route,
        },
    };
}

/** Elevated TUN. It holds no secrets: it only hands Discord's packets to the user-level node. */
export function buildTunConfig(discordExe: string, corePort: number) {
    const processNames = ["Discord.exe", "Update.exe", "updater_bootstrap.exe", "updater_launcher.exe"];
    const discord = {
        type: "logical",
        mode: "or",
        rules: [{ process_path: [discordExe] }, { process_name: processNames }],
    };

    return {
        log: { level: "warn" },
        dns: {
            servers: [
                { type: "local", tag: "local" },
                { type: "https", tag: "remote", server: "9.9.9.9", detour: "veil" },
            ],
            rules: [{
                domain_suffix: ["discord.com", "discord.gg", "discord.media", "discordapp.com", "discordapp.net", "discordcdn.com"],
                action: "route",
                server: "remote",
            }],
            final: "local",
        },
        inbounds: [{
            type: "tun",
            tag: "tun",
            interface_name: TUN_NAME,
            address: [`${TUN_ADDRESS}/30`, `${TUN_ADDRESS_V6}/126`],
            mtu: 1400,
            auto_route: true,
            strict_route: true,
            stack: "mixed",
            route_exclude_address: ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.168.0.0/16", "fc00::/7", "fe80::/10"],
        }],
        outbounds: [
            { type: "direct", tag: "direct" },
            { type: "socks", tag: "veil", server: "127.0.0.1", server_port: corePort, version: "5" },
        ],
        route: {
            auto_detect_interface: true,
            default_domain_resolver: "local",
            rules: [
                { port: 53, action: "hijack-dns" },
                { ...discord, action: "route", outbound: "veil" },
            ],
            final: "direct",
        },
    };
}

export function parseCountries(value: string): string[] {
    const items = value.toLowerCase().split(/[\s,;]+/).filter(Boolean);
    for (const item of items) if (!/^[a-z]{2}$/.test(item)) throw new Error(`Страна: нужен код из двух букв, а не ${item}`);
    return [...new Set(items)];
}

const BRIDGE = /^(?:(?:obfs4|webtunnel|snowflake|meek_lite) )?(?:\d{1,3}(?:\.\d{1,3}){3}|\[[\da-fA-F:]+\]):\d{1,5}(?: [\x21-\x7e]+)*$/;

export function parseBridges(value: string): string[] {
    const lines = value.split(/\r?\n/).map(line => line.trim().replace(/^Bridge\s+/i, "")).filter(Boolean);
    for (const line of lines) if (!BRIDGE.test(line)) throw new Error(`Мост записан неверно: ${line.slice(0, 40)}`);
    return lines;
}

export interface TorOptions {
    ports: Ports;
    dataDir: string;
    geoip: string;
    geoip6: string;
    ownerPid: number;
    countries: string[];
    bridges: string[];
}

const quote = (path: string) => `"${path.replaceAll("\\", "/").replaceAll('"', "")}"`;

export function buildTorrc({ ports, dataDir, geoip, geoip6, ownerPid, countries, bridges }: TorOptions): string {
    return [
        `SocksPort 127.0.0.1:${ports.torSocks}`,
        `ControlPort 127.0.0.1:${ports.torControl}`,
        "CookieAuthentication 1",
        `DataDirectory ${quote(dataDir)}`,
        `GeoIPFile ${quote(geoip)}`,
        `GeoIPv6File ${quote(geoip6)}`,
        `__OwningControllerProcess ${ownerPid}`,
        "ClientOnly 1",
        "AvoidDiskWrites 1",
        "Log notice stdout",
        ...(countries.length ? [`ExitNodes ${countries.map(code => `{${code}}`).join(",")}`, "StrictNodes 1"] : []),
        ...(bridges.length ? [
            "UseBridges 1",
            // Relative on purpose: tor cannot parse spaces here, so it runs with this folder as cwd.
            "ClientTransportPlugin obfs4,webtunnel,snowflake,meek_lite exec pluggable_transports/lyrebird.exe",
            ...bridges.map(bridge => `Bridge ${bridge}`),
        ] : []),
        "",
    ].join("\n");
}

export function isLoopback(host: string): boolean {
    const name = host.toLowerCase().replace(/^\[|\]$/g, "");
    return name === "localhost" || name === "::1" || /^127(?:\.\d{1,3}){3}$/.test(name) || /^::ffff:127(?:\.\d{1,3}){3}$/.test(name);
}

/** Voice gateways and region latency probes. Without them Discord's native module never learns where to send UDP. */
export function isVoiceHost(hostname: string): boolean {
    const name = hostname.toLowerCase();
    return name === "discord.media" || name.endsWith(".discord.media");
}
