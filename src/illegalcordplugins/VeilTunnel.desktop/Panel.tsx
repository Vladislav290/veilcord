/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { Button } from "@components/Button";
import { Heading } from "@components/Heading";
import { Paragraph } from "@components/Paragraph";
import { Margins } from "@utils/margins";
import type { PluginNative } from "@utils/types";
import { chooseFile } from "@utils/web";
import { React, useEffect, useState } from "@webpack/common";

export const Native = VencordNative.pluginHelpers.VeilTunnel as PluginNative<typeof import("./native")>;

type Status = Awaited<ReturnType<typeof Native.getStatus>>;

const row = { display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" } as const;

function describe(status: NonNullable<Status>): string {
    if (!status.active) return "Выключен. Включи плагин и перезапусти Discord";
    if (status.phase === "starting") return status.route === "tor" ? `Подключается к Tor, ${status.progress}%` : "Подключается к VPN";
    if (status.phase === "failed") return "Не работает, сеть Discord закрыта";
    return status.route === "tor" ? "Discord идёт через Tor" : "Discord идёт через VPN";
}

function describeVoice(status: NonNullable<Status>): string {
    if (status.voiceAllowed) return "Голос идёт через VPN";
    if (!status.voiceTunnel) return "Голос заблокирован, чтобы не показать твой IP";
    return status.activeProfile ? "Голос заблокирован, пока не поднят туннель" : "Голос заблокирован: добавь профиль WireGuard";
}

export function Panel() {
    const [status, setStatus] = useState<Status>(null);
    const [result, setResult] = useState("");
    const [busy, setBusy] = useState(false);

    async function refresh() {
        setStatus(await Native.getStatus());
    }

    useEffect(() => {
        void refresh();
        const timer = setInterval(refresh, 1500);
        return () => clearInterval(timer);
    }, []);

    async function act(action: () => ReturnType<typeof Native.checkIp>) {
        setBusy(true);
        setResult("");
        try {
            setResult((await action()).text);
            await refresh();
        } finally {
            setBusy(false);
        }
    }

    async function addProfile() {
        const file = await chooseFile(".conf");
        if (!file) return;
        const text = await file.text();
        await act(() => Native.saveProfile(file.name.replace(/\.conf$/i, "").slice(0, 40), text));
    }

    if (!status) return null;
    const ready = status.active && status.phase === "ready";

    return (
        <section>
            <Heading>{describe(status)}</Heading>
            <Paragraph>{describeVoice(status)}</Paragraph>
            {status.message && <Paragraph role="alert" className={Margins.top8}>{status.message}</Paragraph>}

            <div style={row} className={Margins.top8}>
                <Button disabled={busy || !ready || status.route !== "tor"} onClick={() => act(Native.newIdentity)}>Сменить IP</Button>
                <Button variant="secondary" disabled={busy || !ready} onClick={() => act(Native.checkIp)}>Проверить IP</Button>
                <Button variant="secondary" disabled={busy || !status.active || status.phase === "starting"} onClick={() => act(Native.reconnect)}>Перезапустить туннель</Button>
                {status.voiceTunnel && !status.voiceAllowed && (
                    <Button variant="secondary" disabled={busy || !ready} onClick={() => act(Native.startVoice)}>Поднять голос</Button>
                )}
            </div>
            <Paragraph role="status" className={Margins.top8}>{busy ? "Подожди…" : result}</Paragraph>

            <Heading className={Margins.top16}>Профили WireGuard</Heading>
            <Paragraph className={Margins.bottom8}>Файл .conf от своего сервера или VPN-сервиса. Ключи хранятся зашифрованными.</Paragraph>
            {status.profiles.map(name => (
                <div key={name} style={row} className={Margins.bottom8}>
                    <Paragraph>{name}{name === status.activeProfile ? " (выбран)" : ""}</Paragraph>
                    <Button size="small" disabled={busy || name === status.activeProfile} onClick={() => act(() => Native.selectProfile(name))}>Выбрать</Button>
                    <Button size="small" variant="secondary" disabled={busy} onClick={() => act(() => Native.removeProfile(name))}>Удалить</Button>
                </div>
            ))}
            <Button variant="secondary" disabled={busy} onClick={addProfile}>Добавить файл .conf</Button>
        </section>
    );
}
