"use strict";
if (typeof importScripts === "function") importScripts("adapter.js");

const endpoint = "http://127.0.0.1:47863/flurux/v1";
const utf8 = new TextEncoder();
const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
const unhex = str => Uint8Array.from(str.match(/../g), pair => parseInt(pair, 16));
const random = size => hex(crypto.getRandomValues(new Uint8Array(size)));
const labels = {
    idle: "Ожидание сеанса FLURUX",
    watch: "Замер плеера на основном подключении. Прокси не меняется.",
    ready: "Связь установлена. Проверяем маршрут.",
    active: "Через резерв идут только запросы YouTube и его ресурсов.",
    conflict: "Прокси уже настроен или изменился. Используйте отдельное окно Edge.",
    unsupported: "Проверьте разрешения прокси и доступ к сайтам YouTube.",
    failed: "Маршрут не подтверждён. Проверьте связь с FLURUX.",
    closed: "Вкладки YouTube закрыты. Резерв отключён."
};

async function exchange(key, state, lease = "-", measurement = "-") {
    const nonce = random(16);
    const body = ["v3", Math.floor(Date.now()/1000), nonce, firefox ? "firefox" : "chromium",
        state, lease, measurement].join("|");
    const tag = hex(await crypto.subtle.sign("HMAC", key, utf8.encode(body)));
    const response = await fetch(endpoint, {
        method: "POST", credentials: "omit", cache: "no-store", redirect: "error",
        referrerPolicy: "no-referrer", headers: {"X-Flurux": "1", "Content-Type": "text/plain"},
        body: body + "." + tag, signal: AbortSignal.timeout(2500)
    });
    if (!response.ok || Number(response.headers.get("Content-Length")) > 256) throw Error("offline");
    const result = await response.text();
    const match = /^(ok\|([0-9a-f]{32})\|([0-9a-f]{32})\|([0-9]{1,5})\|(0|144|240|360|480|720|1080|1440|2160|4320)\|(\d{1,10})\|([012])\|([0-3]))\.([0-9a-f]{64})$/.exec(result);
    if (!match || match[2] !== nonce || !await crypto.subtle.verify(
        "HMAC", key, unhex(match[9]), utf8.encode(match[1]))) throw Error("invalid");
    const port = Number(match[4]);
    if (port > 65535 || port === 47863) throw Error("port");
    return {lease: match[3], port, target: Number(match[5]), revision: Number(match[6]),
        revoke: match[7] === "1", watch: match[7] === "2", options: Number(match[8])};
}

let lease = "-", timer, busy, lastLabel = "", paired = false, preference = null;
async function show(state) {
    if (lastLabel === state) return;
    await api.storage.local.set({status: labels[state]});
    lastLabel = state;
}

async function stop(state) {
    if (installed) await release();
    lease = "-";
    preference = null;
    await show(state);
}

async function acknowledgeStop(key, route) {
    await stop("idle");
    await exchange(key, "released", route.lease);
}

async function tick() {
    const {code, lastOpened} = await api.storage.local.get(["code", "lastOpened"]);
    paired = !!code;
    if (!paired) return stop("idle");
    const key = await crypto.subtle.importKey("raw", unhex(code.slice(5)),
        {name: "HMAC", hash: "SHA-256"}, false, ["sign", "verify"]);
    const monitoring = !installed && lease !== "-";
    let state = monitoring ? "watch" : await capability().catch(() => "unsupported");
    let measurement = "-";
    if (monitoring) {
        const series = await measurementScope().catch(() => "");
        measurement = await playback(await youtubeTabs(), preference, series);
    } else if (installed && state === "ready") {
        const tabs = await youtubeTabs();
        state = tabs.length ? "active" : "closed";
        measurement = await playback(tabs, preference);
    }
    if (installed && state !== "active") {
        // Drop our proxy layer before telling FLURUX it can close the tunnel.
        const old = lease;
        await stop(state);
        await exchange(key, state, old);
        return;
    }
    const route = await exchange(key, state, lease, measurement);
    if (route.revoke) return acknowledgeStop(key, route);
    if (route.watch) {
        if (installed || route.port || (monitoring && route.lease !== lease)) return stop("failed");
        lease = route.lease;
        preference = {target: route.target, revision: route.revision, options: route.options};
        return show("watch");
    }
    if (monitoring) return stop("idle");
    if (["closed", "conflict", "unsupported", "failed"].includes(state)) return stop(state);
    if (!route.port) return stop(installed ? "conflict" : "ready");
    if (installed && lease !== route.lease) return stop("failed");
    preference = {target: route.target, revision: route.revision, options: route.options};
    if (installed) {
        if (route.port !== installed) return stop("failed");
        return show("active");
    }
    try {
        await apply(route.port, state);
        lease = route.lease;
        let tabs = await youtubeTabs();
        if (!tabs.length && lastOpened === lease) {
            const old = lease;
            await stop("closed");
            await exchange(key, "closed", old);
            return;
        }
        if (!tabs.length) {
            tabs = [await api.tabs.create({url: "https://www.youtube.com/"})];
        }
        await api.storage.local.set({lastOpened: lease});
        const ack = await exchange(key, "active", lease, await playback(tabs, preference));
        if (ack.revoke) return acknowledgeStop(key, ack);
        if (ack.lease !== lease || ack.port !== installed) return stop("failed");
        await show("active");
    } catch (err) {
        const issue = err.message === "conflict" ? "conflict" : "failed";
        await stop(issue);
        await exchange(key, issue, route.lease).catch(() => {});
    }
}

function refresh() {
    if (busy) return busy;
    clearTimeout(timer);
    busy = tick().catch(() => stop("idle")).finally(() => {
        busy = null;
        if (paired) timer = setTimeout(refresh, lease !== "-" || lastLabel === "ready" ? 2000 : 10000);
    });
    return busy;
}

async function resetPairing(enable) {
    if (busy) await busy;
    await stop("idle");
    if (enable) {
        await api.storage.local.set({code: "FLX1-" + random(32)});
        await api.alarms.create("flurux", {periodInMinutes: 0.5});
    } else {
        await api.storage.local.remove(["code", "lastOpened"]);
        await api.alarms.clear("flurux");
    }
    await refresh();
}

api.runtime.onMessage.addListener((msg, sender, reply) => {
    if (sender.id !== api.runtime.id || sender.url !== api.runtime.getURL("popup.html")) return;
    const action = msg.op === "pair" ? resetPairing(true) :
        msg.op === "forget" ? resetPairing(false) : refresh();
    action.then(() => reply(true), () => reply(false));
    return true;
});
api.alarms.onAlarm.addListener(alarm => { if (alarm.name === "flurux") refresh(); });
api.proxy?.settings?.onChange?.addListener(() => { if (installed) refresh(); });
api.tabs.onRemoved.addListener(() => { if (installed) refresh(); });
api.storage.local.get(["code"]).then(({code}) => {
    if (code) api.alarms.create("flurux", {periodInMinutes: 0.5});
});
// A previous worker may have been killed during an update or a browser crash.
release().then(refresh, () => show("failed"));
