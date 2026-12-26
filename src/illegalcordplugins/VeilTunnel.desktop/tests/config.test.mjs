/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// node --test src/illegalcordplugins/VeilTunnel.desktop/tests/config.test.mjs
// Set SING_BOX to a sing-box.exe path to also validate the generated configs with the real binary.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";

// Node runs this file directly and does not know the path aliases.
// oxlint-disable-next-line path-alias/no-relative
import { buildCoreConfig, buildTorrc, buildTunConfig, isLoopback, isVoiceHost, parseBridges, parseCountries, parseWireGuard } from "../config.ts";
// oxlint-disable-next-line path-alias/no-relative
import { buildSupervisor, SING_BOX_SHA256 } from "../supervisor.ts";

const key = () => generateKeyPairSync("x25519").privateKey.export({ format: "jwk" }).d.replaceAll("-", "+").replaceAll("_", "/") + "=";
const ports = { core: 21001, torSocks: 21002, torControl: 21003 };
const conf = (address = "10.2.0.2/32", extra = "") => `[Interface]
PrivateKey = ${key()}
Address = ${address}
DNS = 10.2.0.1 # comment
${extra}
[Peer]
PublicKey = ${key()}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.7:51820
`;

function singBoxCheck(config) {
    if (!process.env.SING_BOX) return;
    const result = spawnSync(process.env.SING_BOX, ["check", "-c", "stdin"], { input: JSON.stringify(config), encoding: "utf-8" });
    assert.equal(result.status, 0, result.stderr);
}

test("reads a WireGuard file", () => {
    const parsed = parseWireGuard(conf("10.2.0.2, fd00::2/128"));
    assert.deepEqual(parsed.addresses, ["10.2.0.2/32", "fd00::2/128"]);
    assert.equal(parsed.peers[0].port, 51820);
    assert.equal(parsed.dns, "10.2.0.1");
    assert.equal(buildCoreConfig("vpn", ports, parsed).dns.final, "vpn-dns");
});

test("rejects broken and AmneziaWG files", () => {
    assert.throws(() => parseWireGuard("hello"));
    assert.throws(() => parseWireGuard(conf().replace(/PrivateKey = .*/, "PrivateKey = nope")));
    assert.throws(() => parseWireGuard(conf().replace("198.51.100.7:51820", "198.51.100.7")));
    assert.throws(() => parseWireGuard(conf("10.2.0.2/32", "Jc = 4")), /AmneziaWG/);
});

test("without a VPN every UDP packet is rejected", () => {
    const config = buildCoreConfig("tor", ports, null);
    assert.deepEqual(config.route.rules[0], { network: "udp", action: "reject" });
    assert.equal(config.route.final, "tor");
    assert.throws(() => buildCoreConfig("vpn", ports, null));
});

test("with a VPN voice uses it and text keeps the chosen route", () => {
    const config = buildCoreConfig("tor", ports, parseWireGuard(conf()));
    const udp = config.route.rules.filter(rule => rule.network === "udp");
    assert.deepEqual(udp.map(rule => rule.outbound ?? rule.action), ["reject", "vpn"]);
    assert.equal(config.route.final, "tor");
});

test("no generated rule sends Discord direct", () => {
    for (const config of [buildCoreConfig("tor", ports, null), buildCoreConfig("vpn", ports, parseWireGuard(conf()))])
        assert.ok(!JSON.stringify(config.route).includes('"direct"'));
    const tun = buildTunConfig("C:\\Discord\\Discord.exe", ports.core);
    assert.equal(tun.route.rules[1].outbound, "veil");
});

test("sing-box accepts every config", () => {
    const vpn = parseWireGuard(conf());
    const both = parseWireGuard(conf("10.2.0.2/32, fd00::2/128"));
    for (const config of [
        buildCoreConfig("tor", ports, null),
        buildCoreConfig("tor", ports, vpn),
        buildCoreConfig("vpn", ports, vpn),
        buildCoreConfig("vpn", ports, both),
        buildTunConfig("C:\\Users\\a b\\Discord.exe", ports.core),
    ]) singBoxCheck(config);
});

test("torrc input cannot add extra options", () => {
    assert.deepEqual(parseCountries("DE, nl de"), ["de", "nl"]);
    assert.throws(() => parseCountries("de}\nExitPolicy"));
    assert.throws(() => parseBridges("ControlPort 0.0.0.0:9051"));
    assert.equal(parseBridges("Bridge obfs4 198.51.100.1:443 ABCD cert=x iat-mode=0\n\n").length, 1);
    const torrc = buildTorrc({ ports, dataDir: "C:\\a b\\tor", geoip: "g", geoip6: "g6", ownerPid: 1, countries: ["de"], bridges: [] });
    assert.match(torrc, /^ExitNodes \{de\}$/m);
    assert.match(torrc, /^DataDirectory "C:\/a b\/tor"$/m);
});

test("host checks", () => {
    for (const host of ["localhost", "127.0.0.1", "[::1]", "::ffff:127.0.0.1"]) assert.ok(isLoopback(host));
    for (const host of ["127.0.0.1.evil.com", "10.0.0.1", "discord.com"]) assert.ok(!isLoopback(host));
    assert.ok(isVoiceHost("rotterdam123.discord.media"));
    assert.ok(!isVoiceHost("notdiscord.media"));
});

test("the elevated script parses and fits on a command line", { skip: process.platform !== "win32" }, () => {
    const script = buildSupervisor({
        singBox: "C:\\it's here\\sing-box.exe", sha256: SING_BOX_SHA256, stopFile: "C:\\s", parentPid: 1,
        discordExe: "C:\\Discord.exe", config: JSON.stringify(buildTunConfig("C:\\Discord.exe", 1)),
    });
    assert.ok(Buffer.from(script, "utf16le").toString("base64").length < 30_000);
    const encoded = Buffer.from(script).toString("base64");
    const out = execFileSync("powershell.exe", ["-NoProfile", "-Command",
        `$e=$null; [void][Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}')),[ref]$null,[ref]$e); $e.Count`,
    ], { encoding: "utf-8" });
    assert.equal(out.trim(), "0");
});
