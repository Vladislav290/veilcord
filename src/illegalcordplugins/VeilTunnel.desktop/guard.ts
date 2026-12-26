/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import dgram from "dgram";
import dns from "dns";
import { app, net as electronNet } from "electron";
import net from "net";

import { isLoopback } from "./config";

const BLOCKED = "VeilTunnel: прямое соединение запрещено";

function getTarget(args: unknown[]): { host?: string; path?: string; } {
    // Node passes its own already-normalized [options, callback] array internally.
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    if (typeof first === "object" && first !== null) return first;
    if (typeof first === "number" || typeof first === "string" && /^\d+$/.test(first))
        return { host: typeof args[1] === "string" ? args[1] : undefined };
    return { path: String(first) };
}

/**
 * Node's sockets ignore the Chromium proxy, so plugin code in the main process would show the
 * real address. fetch moves to Chromium's stack, and every other non-local socket is refused.
 */
export function installNodeGuard(): void {
    const { connect } = net.Socket.prototype;
    net.Socket.prototype.connect = function (this: net.Socket, ...args: any[]) {
        const { host, path } = getTarget(args);
        if (path || isLoopback(host ?? "localhost")) return Reflect.apply(connect, this, args);
        process.nextTick(() => this.destroy(new Error(BLOCKED)));
        return this;
    } as typeof connect;

    const { send, connect: udpConnect } = dgram.Socket.prototype;
    dgram.Socket.prototype.send = function (this: dgram.Socket, ...args: any[]) {
        // send(msg, [offset, length,] [port] [, address] [, callback])
        const address = args.slice(1).find(arg => typeof arg === "string") ?? "localhost";
        if (isLoopback(address)) return Reflect.apply(send, this, args);
        const callback = args.at(-1);
        if (typeof callback === "function") process.nextTick(callback, new Error(BLOCKED));
    } as typeof send;
    dgram.Socket.prototype.connect = function (this: dgram.Socket, ...args: any[]) {
        const address = args.find(arg => typeof arg === "string") ?? "localhost";
        if (isLoopback(address)) return Reflect.apply(udpConnect, this, args);
        process.nextTick(() => this.emit("error", new Error(BLOCKED)));
    } as typeof udpConnect;

    // Lookups would reveal host names to the provider even when the connection itself is refused.
    for (const target of [dns, dns.Resolver.prototype, dns.promises, dns.promises.Resolver.prototype] as Record<string, any>[]) {
        const isAsync = target === dns.promises || target === dns.promises.Resolver.prototype;
        for (const name of Object.getOwnPropertyNames(target)) {
            if (!/^(?:lookup|lookupService|resolve\w*|reverse)$/.test(name)) continue;
            const original = target[name];
            target[name] = function (this: unknown, host: string, ...args: any[]) {
                if (isLoopback(String(host))) return Reflect.apply(original, this, [host, ...args]);
                const error = new Error(BLOCKED);
                if (isAsync) return Promise.reject(error);
                const callback = args.at(-1);
                if (typeof callback === "function") process.nextTick(callback, error);
            };
        }
    }

    globalThis.fetch = (async (input: any, init?: any) => {
        await app.whenReady();
        return electronNet.fetch(input instanceof URL ? input.href : input, init);
    }) as typeof fetch;
}
