/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { isTrustedSender } from "@illegalcordplugins/DiscordHardened/nativeSecurity";
import { closeOverrideConnections, retryProxyOverride, setProxyOverride } from "@illegalcordplugins/DiscordHardened/nativeSession";
import { NativeSettings, RendererSettings } from "@main/settings";
import { DATA_DIR } from "@main/utils/constants";
import { type ChildProcess, execFile, spawn } from "child_process";
import { randomInt } from "crypto";
import { app, BrowserWindow, dialog, type IpcMainInvokeEvent, net as electronNet, safeStorage } from "electron";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "fs";
import net from "net";
import { networkInterfaces } from "os";
import { join } from "path";
import { setTimeout as sleep } from "timers/promises";
import { promisify } from "util";

import { type BridgeMode, buildCoreConfig, buildTorrc, buildTunConfig, isVoiceHost, parseBridges, parseCountries, parseWireGuard, type Ports, type Route, TUN_NAME, type WireGuardConfig } from "./config";
import { installNodeGuard } from "./guard";
import { buildLauncher, buildSupervisor, SING_BOX_SHA256 } from "./supervisor";

const run = promisify(execFile);

const BIN_DIR = join(DATA_DIR, "tunnel");
const TOR_DIR = join(BIN_DIR, "tor");
const TOR_EXE = join(TOR_DIR, "tor.exe");
const SING_BOX = join(BIN_DIR, "sing-box.exe");
const STATE_DIR = join(BIN_DIR, "state");
const STOP_FILE = join(STATE_DIR, "stop");
const PID_FILE = join(STATE_DIR, "pids.json");
const BOOTSTRAP_TIMEOUT_MS = 180_000;

type Phase = "off" | "starting" | "ready" | "failed";

let phase: Phase = "off";
let message = "";
let progress = 0;
let ports: Ports | null = null;
let prepared = false;
let core: ChildProcess | null = null;
let tor: ChildProcess | null = null;
let tunRequested = false;
let quitting = false;
let lastIdentity = 0;

function getConfig() {
    const store = RendererSettings.store.plugins?.VeilTunnel;
    return {
        enabled: store?.enabled === true,
        route: (store?.route === "vpn" ? "vpn" : "tor") as Route,
        countries: String(store?.exitCountries ?? ""),
        bridgeMode: (["snowflake", "obfs4", "custom"].includes(store?.bridgeMode) ? store!.bridgeMode : "none") as BridgeMode,
        customBridges: String(store?.customBridges ?? ""),
        voiceTunnel: store?.voice === "tunnel",
    };
}

// The route is fixed for the lifetime of the process, so switching the plugin off cannot expose traffic mid-session.
const active = getConfig().enabled && process.platform === "win32";

function getProfiles(): Record<string, string> {
    return NativeSettings.store.plugins.VeilTunnel?.profiles ?? {};
}

function getActiveProfile(): string | null {
    const name = NativeSettings.store.plugins.VeilTunnel?.activeProfile;
    return typeof name === "string" && name in getProfiles() ? name : null;
}

function writeProfiles(profiles: Record<string, string>, activeProfile: string | null) {
    NativeSettings.store.plugins.VeilTunnel = { profiles, activeProfile };
}

function loadVpn(): WireGuardConfig | null {
    const name = getActiveProfile();
    if (!name) return null;
    return parseWireGuard(safeStorage.decryptString(Buffer.from(getProfiles()[name], "base64")));
}

/** Discord reads the proxy variables synchronously at startup, so there is no time to probe. A clash fails closed. */
function pickPorts(): Ports {
    const base = 20_000 + randomInt(8_000) * 3;
    return { core: base, torSocks: base + 1, torControl: base + 2 };
}

function isAlive(child: ChildProcess | null): boolean {
    return child !== null && child.exitCode === null && child.signalCode === null;
}

function killChild(child: ChildProcess | null) {
    if (isAlive(child)) child!.kill();
}

function savePids() {
    writeFileSync(PID_FILE, JSON.stringify({ owner: process.pid }));
}

/** After a crash the old helpers keep running. Only processes started from our own folder are touched. */
async function cleanOrphans() {
    if (!existsSync(PID_FILE)) return;
    try {
        const { owner } = JSON.parse(readFileSync(PID_FILE, "utf-8"));
        process.kill(owner, 0);
        // The other instance is still running and needs its helpers.
        if (owner !== process.pid) return;
    } catch { }
    const dir = BIN_DIR.replaceAll("'", "''");
    await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        `Get-Process tor,sing-box,lyrebird -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith('${dir}\\') } | Stop-Process -Force`,
    ], { windowsHide: true }).catch(() => { });
}

async function waitForPort(port: number, child: ChildProcess) {
    for (let i = 0; i < 100; i++) {
        if (!isAlive(child)) throw new Error("процесс завершился сразу после запуска");
        const open = await new Promise<boolean>(resolve => {
            const socket = net.connect(port, "127.0.0.1");
            socket.once("connect", () => { socket.destroy(); resolve(true); });
            socket.once("error", () => resolve(false));
        });
        if (open) return;
        await sleep(100);
    }
    throw new Error(`порт ${port} не открылся`);
}

async function startCore() {
    const { route } = getConfig();
    const old = core;
    core = null;
    if (isAlive(old)) {
        const closed = new Promise(resolve => old!.once("exit", resolve));
        old!.kill();
        await closed;
    }
    const config = buildCoreConfig(route, ports!, loadVpn());
    const child = spawn(SING_BOX, ["run", "--disable-color", "-c", "stdin"], { cwd: STATE_DIR, windowsHide: true, stdio: ["pipe", "ignore", "pipe"] });
    core = child;
    let errors = "";
    child.stderr!.on("data", chunk => { errors = (errors + chunk).slice(-600); });
    child.once("error", error => { errors = error.message; });
    child.once("exit", () => {
        if (core !== child || quitting) return;
        // The port is gone, so every connection fails instead of going direct.
        phase = "failed";
        message = `Узел остановился: ${errors.trim().split("\n").at(-1) ?? ""}`;
    });
    // The key travels over stdin and is never written to disk in the clear.
    child.stdin!.on("error", () => { });
    child.stdin!.end(JSON.stringify(config));
    try {
        await waitForPort(ports!.core, child);
    } catch (error) {
        throw new Error(`sing-box: ${errors.trim().split("\n").at(-1) || (error as Error).message}`);
    }
}

function getBridges(): string[] {
    const { bridgeMode, customBridges } = getConfig();
    if (bridgeMode === "none") return [];
    if (bridgeMode === "custom") {
        const bridges = parseBridges(customBridges);
        if (!bridges.length) throw new Error("Выбраны свои мосты, но список пуст");
        return bridges;
    }
    const data = JSON.parse(readFileSync(join(TOR_DIR, "pluggable_transports", "pt_config.json"), "utf-8"));
    return parseBridges(data.bridges[bridgeMode].join("\n"));
}

async function control(...commands: string[]): Promise<string> {
    const cookie = readFileSync(join(STATE_DIR, "tor", "control_auth_cookie")).toString("hex");
    return new Promise((resolve, reject) => {
        const socket = net.connect(ports!.torControl, "127.0.0.1");
        let reply = "";
        socket.setEncoding("utf-8");
        socket.setTimeout(5000, () => socket.destroy(new Error("Tor не отвечает")));
        socket.on("data", chunk => { reply += chunk; });
        socket.once("error", reject);
        socket.once("close", () => {
            const failure = /^[45]\d\d[ -].*$/m.exec(reply);
            if (failure) reject(new Error(`Tor: ${failure[0]}`));
            else resolve(reply);
        });
        socket.write([`AUTHENTICATE ${cookie}`, ...commands, "QUIT", ""].join("\r\n"));
    });
}

async function startTor() {
    if (isAlive(tor)) return;
    const { countries } = getConfig();
    const dataDir = join(STATE_DIR, "tor");
    mkdirSync(dataDir, { recursive: true });
    const torrc = join(STATE_DIR, "torrc");
    writeFileSync(torrc, buildTorrc({
        ports: ports!,
        dataDir,
        geoip: join(TOR_DIR, "data", "geoip"),
        geoip6: join(TOR_DIR, "data", "geoip6"),
        ownerPid: process.pid,
        countries: parseCountries(countries),
        bridges: getBridges(),
    }));

    // --defaults-torrc must point at something harmless, otherwise tor looks for a system-wide file.
    const child = spawn(TOR_EXE, ["--defaults-torrc", join(STATE_DIR, "none"), "--ignore-missing-torrc", "-f", torrc], {
        cwd: TOR_DIR, windowsHide: true, stdio: ["ignore", "pipe", "ignore"],
    });
    tor = child;
    let problem = "";
    child.once("error", error => { problem = error.message; });
    child.stdout!.setEncoding("utf-8").on("data", (chunk: string) => {
        for (const line of chunk.split("\n")) {
            const step = /Bootstrapped (\d+)%/.exec(line);
            if (step) progress = Number(step[1]);
            if (/\[(?:warn|err)\]/.test(line)) problem = line.replace(/^.*?\[(?:warn|err)\] /, "").trim();
        }
    });
    child.once("exit", () => {
        if (tor !== child || quitting) return;
        phase = "failed";
        message = `Tor остановился. ${problem}`;
    });

    const deadline = Date.now() + BOOTSTRAP_TIMEOUT_MS;
    while (progress < 100) {
        if (!isAlive(child)) throw new Error(`Tor не запустился. ${problem}`);
        if (Date.now() > deadline) {
            child.kill();
            throw new Error(`Tor не подключился за 3 минуты (${progress}%). ${problem}`);
        }
        await sleep(200);
    }
}

function isTunUp(): boolean {
    return TUN_NAME in networkInterfaces();
}

function isVoiceAllowed(): boolean {
    return phase === "ready" && getConfig().voiceTunnel && getActiveProfile() !== null && isAlive(core) && isTunUp();
}

async function startVoiceTunnel(): Promise<void> {
    if (isTunUp()) return;
    if (!getActiveProfile()) throw new Error("Для голоса нужен профиль WireGuard");
    rmSync(STOP_FILE, { force: true });
    const script = buildSupervisor({
        singBox: SING_BOX,
        sha256: SING_BOX_SHA256,
        stopFile: STOP_FILE,
        parentPid: process.pid,
        discordExe: process.execPath,
        config: JSON.stringify(buildTunConfig(process.execPath, ports!.core)),
    });
    try {
        await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", buildLauncher(script)], { windowsHide: true });
    } catch {
        throw new Error("Запрос прав администратора отклонён, голос заблокирован");
    }
    tunRequested = true;
    for (let i = 0; i < 60; i++) {
        if (isTunUp()) return;
        await sleep(500);
    }
    throw new Error("Туннель для голоса не поднялся, голос заблокирован");
}

async function start(): Promise<boolean> {
    phase = "starting";
    message = "";
    progress = 0;
    try {
        for (const file of [TOR_EXE, SING_BOX]) if (!existsSync(file)) throw new Error(`Нет файла ${file}. Запусти install.ps1`);
        mkdirSync(STATE_DIR, { recursive: true });
        if (!prepared) {
            await cleanOrphans();
            savePids();
            prepared = true;
        }
        // Decrypting a profile needs Electron to be ready.
        if (getActiveProfile()) await app.whenReady();
        const { route, voiceTunnel } = getConfig();
        await Promise.all([startCore(), route === "tor" ? startTor() : undefined]);
        phase = "ready";
        // Text keeps working when the voice tunnel is refused; only voice stays blocked.
        if (voiceTunnel) void startVoiceTunnel().catch(error => { message = error.message; });
        return true;
    } catch (error) {
        phase = "failed";
        message = error instanceof Error ? error.message : String(error);
        killChild(core);
        killChild(tor);
        return false;
    }
}

function getProxyRules() {
    return `socks5://127.0.0.1:${ports?.core ?? 9}`;
}

/** Discord's own page cannot load without the tunnel, so the way out has to be a native dialog. */
async function startWithDialog(): Promise<boolean> {
    while (!await start()) {
        await app.whenReady();
        const { response } = await dialog.showMessageBox({
            type: "warning",
            title: "Veilcord",
            message: "Туннель не запустился",
            detail: `${message}\n\nDiscord не выходит в сеть напрямую, пока туннель включён.`,
            buttons: ["Повторить", "Выключить туннель", "Закрыть Discord"],
            defaultId: 0,
            cancelId: 2,
            noLink: true,
        });
        if (response === 0) continue;
        if (response === 1) {
            RendererSettings.store.plugins!.VeilTunnel.enabled = false;
            app.relaunch();
        }
        app.quit();
        return false;
    }
    return true;
}

function stopAll() {
    quitting = true;
    if (tunRequested) try { writeFileSync(STOP_FILE, ""); } catch { }
    killChild(core);
    killChild(tor);
    rmSync(PID_FILE, { force: true });
}

if (active) {
    // Chromium must never ask the system resolver, not even for prefetching.
    app.commandLine.appendSwitch("host-resolver-rules", "MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1");
    app.commandLine.appendSwitch("disable-quic");
    installNodeGuard();
    ports = pickPorts();
    // The native updater runs before any window and ignores the Chromium proxy, but it honours these.
    for (const name of ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"]) process.env[name] = `http://127.0.0.1:${ports.core}`;
    process.env.NO_PROXY = "localhost,127.0.0.1";
    setProxyOverride({
        getRules: getProxyRules,
        ready: startWithDialog(),
        isBlocked: hostname => isVoiceHost(hostname) && !isVoiceAllowed(),
    });
    app.on("web-contents-created", (_, contents) => contents.setWebRTCIPHandlingPolicy("disable_non_proxied_udp"));
    app.once("will-quit", stopAll);
}

export function getStatus(event: IpcMainInvokeEvent) {
    if (!isTrustedSender(event)) return null;
    const { route, voiceTunnel } = getConfig();
    return {
        active,
        phase,
        message,
        progress,
        route,
        voiceTunnel,
        voiceAllowed: active && isVoiceAllowed(),
        profiles: Object.keys(getProfiles()),
        activeProfile: getActiveProfile(),
    };
}

type Result = { ok: true; text: string; } | { ok: false; text: string; };

async function attempt(event: IpcMainInvokeEvent, action: () => Promise<string> | string): Promise<Result> {
    if (!isTrustedSender(event)) return { ok: false, text: "Нет доступа" };
    try {
        return { ok: true, text: await action() };
    } catch (error) {
        return { ok: false, text: error instanceof Error ? error.message : String(error) };
    }
}

export const newIdentity = (event: IpcMainInvokeEvent) => attempt(event, async () => {
    if (!active || phase !== "ready") throw new Error("Туннель не запущен");
    if (getConfig().route !== "tor") throw new Error("В режиме VPN адрес меняется выбором другого профиля");
    // Tor silently delays a second request made within ten seconds.
    const wait = Math.ceil((lastIdentity + 10_000 - Date.now()) / 1000);
    if (wait > 0) throw new Error(`Подожди ${wait} с`);
    await control("SIGNAL NEWNYM");
    lastIdentity = Date.now();
    // Open connections stay on the old circuit until they are closed.
    await closeOverrideConnections();
    return "Новая цепочка Tor. Discord переподключается";
});

export const checkIp = (event: IpcMainInvokeEvent) => attempt(event, async () => {
    if (!active || phase !== "ready") throw new Error("Туннель не запущен");
    const response = await electronNet.fetch("https://check.torproject.org/api/ip", { cache: "no-store", signal: AbortSignal.timeout(30_000) });
    const { IP, IsTor } = await response.json() as { IP: string; IsTor: boolean; };
    return `${IP}, ${IsTor ? "выход Tor" : "не Tor"}`;
});

export const reconnect = (event: IpcMainInvokeEvent) => attempt(event, async () => {
    if (!active) throw new Error("Включи плагин и перезапусти Discord");
    if (phase === "starting") throw new Error("Уже запускается");
    killChild(tor);
    tor = null;
    const ready = start();
    retryProxyOverride(ready);
    if (!await ready) throw new Error(message);
    await closeOverrideConnections();
    return "Туннель перезапущен";
});

export const startVoice = (event: IpcMainInvokeEvent) => attempt(event, async () => {
    if (!active || phase !== "ready") throw new Error("Туннель не запущен");
    if (!getConfig().voiceTunnel) throw new Error("Сначала выбери голос через VPN");
    await startVoiceTunnel();
    message = "";
    return "Голос идёт через VPN";
});

export const saveProfile = (event: IpcMainInvokeEvent, name: unknown, text: unknown) => attempt(event, async () => {
    if (typeof name !== "string" || !/^[\p{L}\p{N} ._-]{1,40}$/u.test(name) || name === "__proto__") throw new Error("Имя: до 40 букв и цифр");
    if (typeof text !== "string") throw new Error("Пустой файл");
    parseWireGuard(text);
    if (!safeStorage.isEncryptionAvailable()) throw new Error("Шифрование Windows недоступно");
    const profiles = { ...getProfiles(), [name]: safeStorage.encryptString(text).toString("base64") };
    if (Object.keys(profiles).length > 20) throw new Error("Не больше 20 профилей");
    writeProfiles(profiles, name);
    return applyProfile();
});

export const selectProfile = (event: IpcMainInvokeEvent, name: unknown) => attempt(event, async () => {
    if (typeof name !== "string" || !Object.hasOwn(getProfiles(), name)) throw new Error("Нет такого профиля");
    writeProfiles({ ...getProfiles() }, name);
    return applyProfile();
});

export const removeProfile = (event: IpcMainInvokeEvent, name: unknown) => attempt(event, async () => {
    if (typeof name !== "string" || !Object.hasOwn(getProfiles(), name)) throw new Error("Нет такого профиля");
    const current = getActiveProfile();
    const { [name]: _, ...rest } = getProfiles();
    writeProfiles(rest, current === name ? null : current);
    return current === name ? applyProfile() : "Профиль удалён";
});

/** The ports stay the same, so the elevated tunnel keeps working without a second UAC prompt. */
async function applyProfile(): Promise<string> {
    if (!active || phase !== "ready") return "Сохранено";
    try {
        await startCore();
    } catch (error) {
        phase = "failed";
        message = (error as Error).message;
        throw error;
    }
    await closeOverrideConnections();
    return "Профиль применён. Discord переподключается";
}

export function reloadWindows(event: IpcMainInvokeEvent) {
    if (isTrustedSender(event)) BrowserWindow.fromWebContents(event.sender)?.reload();
}
