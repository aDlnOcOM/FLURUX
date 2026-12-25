/* Proxy settings belong to the current normal profile. Never write Windows settings. */
"use strict";
const api = globalThis.browser || globalThis.chrome;
const firefox = !!api.proxy?.onRequest;
const sites = ["youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "googlevideo.com"];
const exact = ["youtubei.googleapis.com", "youtube.googleapis.com"];
const pages = sites.slice(0, 3).map(s => "https://*." + s + "/*");
const origins = sites.map(s => "https://*." + s + "/*").concat(exact.map(s => "https://" + s + "/*"));
const own = "controlled_by_this_extension";
const scope = "regular_only";

function isYouTube(host, suffixes, names) {
    host = host.toLowerCase().replace(/\.$/, "");
    for (var i = 0; i < suffixes.length; i++) {
        var name = suffixes[i];
        if (host === name || host.slice(-(name.length + 1)) === "." + name) return true;
    }
    return names.indexOf(host) !== -1;
}

function pac(port) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error("port");
    // Embed only constants in the PAC, never data supplied by a page.
    return "/* FLURUX v1 */\n" + isYouTube.toString() +
        "\nfunction FindProxyForURL(url,host) { return url.indexOf('https:') === 0 && isYouTube(host," +
        JSON.stringify(sites) + "," + JSON.stringify(exact) +
        ") ? 'SOCKS5 127.0.0.1:" + port + "' : 'DIRECT'; }";
}

let installed = 0;
function firefoxRoute(request) {
    if (!installed || request.incognito) return undefined;
    const url = new URL(request.url);
    if (url.protocol !== "https:" || !isYouTube(url.hostname, sites, exact)) return undefined;
    return [{type: "socks", host: "127.0.0.1", port: installed, proxyDNS: true}, null];
}

async function capability() {
    if (!api.proxy?.settings || !await api.permissions.contains({permissions: ["proxy"], origins}))
        return "unsupported";
    const current = await api.proxy.settings.get({});
    if (["not_controllable", "controlled_by_other_extensions"].includes(current.levelOfControl))
        return "conflict";
    if (firefox) {
        const kind = current.value?.proxyType;
        if (kind !== "none" && kind !== "system") return "conflict";
        if (installed && !api.proxy.onRequest.hasListener(firefoxRoute)) return "failed";
        return "ready";
    }
    if (installed) {
        return current.levelOfControl === own && current.value.mode === "pac_script" &&
            current.value.pacScript?.data === pac(installed) ? "ready" : "conflict";
    }
    if (current.levelOfControl !== "controllable_by_this_extension") return "conflict";
    if (current.value.mode === "system") return "system";
    return current.value.mode === "direct" ? "ready" : "conflict";
}

async function release() {
    if (firefox) {
        if (api.proxy.onRequest.hasListener(firefoxRoute)) api.proxy.onRequest.removeListener(firefoxRoute);
        if (api.proxy.onRequest.hasListener(firefoxRoute)) throw Error("release");
    } else if (api.proxy?.settings) {
        if (!installed && !(await api.storage.local.get(["pendingProxy"])).pendingProxy &&
            (await api.proxy.settings.get({})).levelOfControl !== own) return;
        // clear removes only our layer, even if a newer policy or extension currently shadows it.
        await api.proxy.settings.clear({scope});
        if ((await api.proxy.settings.get({})).levelOfControl === own) throw Error("release");
        await api.storage.local.remove(["pendingProxy"]);
    }
    installed = 0;
}

async function apply(port, baseline) {
    if (await capability() !== baseline) throw Error("conflict");
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error("port");
    if (installed === port) return;
    if (installed) throw Error("conflict");
    installed = port;
    if (firefox) {
        api.proxy.onRequest.addListener(firefoxRoute, {urls: origins});
    } else {
        const value = {mode: "pac_script", pacScript: {data: pac(port), mandatory: true}};
        // If the worker is interrupted, clean up our layer even if another extension took precedence.
        await api.storage.local.set({pendingProxy:true});
        await api.proxy.settings.set({value, scope});
    }
    if (await capability() !== "ready") throw Error("conflict");
}

async function youtubeTabs() {
    return (await api.tabs.query({url: pages})).filter(tab => !tab.incognito);
}

async function measurementScope() {
    // Only an unmodified profile can provide evidence about the primary route.
    const current = await api.proxy.settings.get({});
    if (current.levelOfControl !== "controllable_by_this_extension") return "";
    const mode = firefox ? current.value.proxyType : current.value.mode;
    if (mode === "system") return "s";
    return mode === (firefox ? "none" : "direct") ? "d" : "";
}

async function playback(tabs, preference, series = "") {
    const tab = tabs.find(t => t.active) || tabs[0];
    if (!tab || !preference) return "-";
    let timeout;
    try {
        // A frozen tab must never prevent a proxy rollback.
        const result = await Promise.race([
            api.tabs.sendMessage(tab.id, {read: "playback", ...preference, series}),
            new Promise(resolve => { timeout = setTimeout(() => resolve("-"), 400); })
        ]);
        return typeof result === "string" && /^[0-9a-z,:-]{1,165}$/.test(result) && result !== "-"
            ? preference.revision + ":" + result : "-";
    } catch {
        return "-";
    } finally {
        clearTimeout(timeout);
    }
}
