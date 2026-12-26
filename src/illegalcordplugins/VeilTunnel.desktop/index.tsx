/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { definePluginSettings } from "@api/Settings";
import definePlugin, { OptionType } from "@utils/types";
import { ChannelActions, showToast } from "@webpack/common";

import { parseBridges, parseCountries } from "./config";
import { Native, Panel } from "./Panel";

function check(parse: () => unknown): true | string {
    try {
        parse();
        return true;
    } catch (error) {
        return (error as Error).message;
    }
}

const settings = definePluginSettings({
    panel: {
        type: OptionType.COMPONENT,
        component: Panel,
    },
    route: {
        type: OptionType.SELECT,
        displayName: "Маршрут",
        description: "Через что идут чат, картинки и вход в аккаунт.",
        options: [
            { label: "Tor", value: "tor", default: true },
            { label: "VPN (WireGuard)", value: "vpn" },
        ],
        restartNeeded: true,
    },
    voice: {
        type: OptionType.SELECT,
        displayName: "Голос и демонстрация экрана",
        description: "Tor не передаёт UDP, поэтому голосу нужен VPN. При запуске Windows спросит права администратора.",
        options: [
            { label: "Заблокировать", value: "block", default: true },
            { label: "Через VPN", value: "tunnel" },
        ],
        restartNeeded: true,
    },
    exitCountries: {
        type: OptionType.STRING,
        displayName: "Страны выхода Tor",
        description: "Коды через запятую, например de, nl. Пусто: любая страна.",
        default: "",
        restartNeeded: true,
        isValid: (value: string) => check(() => parseCountries(value)),
    },
    bridgeMode: {
        type: OptionType.SELECT,
        displayName: "Мосты Tor",
        description: "Нужны, если провайдер блокирует Tor.",
        options: [
            { label: "Без мостов", value: "none", default: true },
            { label: "Snowflake", value: "snowflake" },
            { label: "obfs4", value: "obfs4" },
            { label: "Свои", value: "custom" },
        ],
        restartNeeded: true,
    },
    customBridges: {
        type: OptionType.STRING,
        displayName: "Свои мосты",
        description: "По одному на строку: obfs4, webtunnel или snowflake.",
        default: "",
        multiline: true,
        restartNeeded: true,
        hidden() { return this.store.bridgeMode !== "custom"; },
        isValid: (value: string) => check(() => parseBridges(value)),
    },
});

let timer: ReturnType<typeof setInterval> | undefined;

export default definePlugin({
    name: "VeilTunnel",
    description: "Пускает весь Discord через Tor или VPN, меняет IP и не даёт WebRTC показать настоящий адрес.",
    authors: [{ name: "Veilcord", id: 0n }],
    tags: ["Privacy", "Voice"],
    requiresRestart: true,
    settings,

    start() {
        let hadVoice = false;
        timer = setInterval(async () => {
            if (settings.store.voice !== "tunnel") return;
            const voiceAllowed = (await Native.getStatus())?.voiceAllowed ?? false;
            if (hadVoice && !voiceAllowed) {
                ChannelActions.disconnect();
                showToast({ text: "Туннель упал, голос отключён", variant: "critical" });
            }
            hadVoice = voiceAllowed;
        }, 1000);
    },

    stop() {
        clearInterval(timer);
    },
});
