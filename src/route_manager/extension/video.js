"use strict";

// No page code, tab URL or video title is sent to the desktop application.
const extension = globalThis.browser || globalThis.chrome;
const levels = [144, 240, 360, 480, 720, 1080, 1440, 2160, 4320];
let records = new WeakMap();
let interaction = 0;
const ms = () => Math.round(performance.now());
const visible = item => item && item.getClientRects().length > 0;
const playerFor = video => video.closest("#movie_player, .html5-video-player");
const advertising = player => player?.classList.contains("ad-showing") ||
    player?.classList.contains("ad-interrupting");
const newStream = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 100000000).padStart(8, "0");

function reset(video, previous) {
    const record = {
        // Local, short-lived grouping only. Never derive this from a page address or video ID.
        stream: newStream(),
        start: null, first: null, playing: false, waiting: null, waits: 0, waitingMs: 0,
        seeking: null, seeks: 0, seekMs: null, seekGeneration: 0,
        choice: previous?.choice || {action: "none", target: 0, revision: -1, formats: []}
    };
    records.set(video, record);
    return record;
}

function observe(video) {
    return records.get(video) || reset(video);
}

function finishWait(record) {
    if (record.waiting !== null) record.waitingMs += ms() - record.waiting;
    record.waiting = null;
}

function mediaEvent(event) {
    const video = event.target;
    if (video.tagName !== "VIDEO") return;
    const player = playerFor(video);
    if (!player || advertising(player)) return;
    const r = observe(video);
    switch (event.type) {
        case "loadstart":
            // play() may fire before loadstart when a live source is attached.
            if (r.start === null || r.playing || r.first !== null) reset(video, r);
            break;
        case "play":
            if (r.start !== null) break;
            r.start = ms();
            const start = r.start;
            video.requestVideoFrameCallback?.(() => {
                if (r.start === start && !r.seeks && !advertising(player)) r.first = ms() - start;
            });
            break;
        case "playing":
            finishWait(r);
            r.playing = true;
            break;
        case "waiting":
            if (r.playing && !video.paused && !video.seeking && r.seeking === null && r.waiting === null) {
                r.waits++;
                r.waiting = ms();
            }
            break;
        case "pause":
        case "ended":
            r.stream = newStream();
            finishWait(r);
            r.playing = false;
            if (r.first === null) r.start = null;
            break;
        case "ratechange":
            r.stream = newStream();
            break;
        case "seeking":
            finishWait(r);
            if (r.seeking === null) {
                r.seeks++;
                r.seeking = ms();
            }
            r.seekMs = null;
            r.seekGeneration++;
            break;
        case "seeked": {
            const start = r.seeking;
            const generation = r.seekGeneration;
            r.seeking = null;
            if (start !== null) video.requestVideoFrameCallback?.(() => {
                if (generation === r.seekGeneration) r.seekMs = ms() - start;
            });
            break;
        }
    }
}

for (const type of ["loadstart", "play", "playing", "waiting", "pause", "ended", "seeking", "seeked", "ratechange"])
    document.addEventListener(type, mediaEvent, true);
document.addEventListener("yt-navigate-start", () => {
    records = new WeakMap();
    interaction++;
}, true);
document.addEventListener("visibilitychange", () => {
    for (const video of document.querySelectorAll("video.html5-main-video")) {
        const r = records.get(video);
        if (r) r.stream = newStream();
    }
}, true);

function options(player) {
    const result = new Map();
    for (const item of player.querySelectorAll(".ytp-settings-menu .ytp-menuitem[role=menuitemradio]")) {
        if (!visible(item) || item.getAttribute("aria-disabled") === "true") continue;
        const text = item.textContent.trim();
        if (/premium|премиум/i.test(text)) continue;
        const match = /^(\d{3,4})p(?:\d{2,3})?(?!\d)/i.exec(text);
        if (match && levels.includes(Number(match[1]))) result.set(Number(match[1]),item);
        else if (/^(авто|auto)(?:\s|$)/i.test(text)) result.set(0,item);
    }
    return result;
}

function formats(items) {
    return [...items.keys()].filter(Boolean).sort((a,b) => b-a);
}

function userAction(event) {
    if (!event.isTrusted) return;
    interaction++;
    if (event.type === "keydown" && !["Enter"," "].includes(event.key)) return;
    const item = event.target.closest?.(".ytp-menuitem[role=menuitemradio]");
    const player = item && playerFor(item);
    const video = player?.querySelector("video.html5-main-video");
    if (!video) return;
    const items = options(player);
    if (formats(items).length && [...items.values()].includes(item)) {
        const choice = observe(video).choice;
        choice.action = "user";
        choice.formats = formats(items);
    }
}

for (const type of ["pointerdown","click","keydown"]) document.addEventListener(type,userAction,true);

async function waitForMenu(find, valid) {
    for (let attempt = 0; attempt < 10 && valid(); attempt++) {
        const result = find();
        if (result) return result;
        await new Promise(resolve => setTimeout(resolve, 40));
    }
    return null;
}

// Only touch a recognized YouTube quality menu, once for a user-selected goal.
async function requestFormat(video, player, choice) {
    const before = interaction;
    const valid = () => interaction === before && !document.hidden && video.isConnected &&
        !advertising(player) && records.get(video)?.choice === choice;
    const button = await waitForMenu(() => {
        const control = player.querySelector(".ytp-settings-button");
        return visible(control) && control;
    }, valid);
    if (!button || !valid() || button.getAttribute("aria-expanded") !== "false") return;
    const entries = () => [...player.querySelectorAll(".ytp-settings-menu .ytp-menuitem")];
    button.click();
    try {
        const quality = await waitForMenu(() => entries().find(item =>
            visible(item) && /^(quality|качество)$/i.test(
                item.querySelector(".ytp-menuitem-label")?.textContent.trim() || "")), valid);
        if (!quality || !valid()) return;
        quality.click();
        const items = await waitForMenu(() => {
            const choices = options(player);
            return formats(choices).length && choices.has(0) ? choices : null;
        }, valid);
        if (!items || !valid()) return;
        choice.formats = formats(items);
        const requested = items.get(choice.target);
        if (!requested) {
            choice.action = "limited";
            return;
        }
        if (requested.getAttribute("aria-checked") !== "true") requested.click();
        choice.action = choice.target ? "request" : "auto";
    } finally {
        if (valid() && button.getAttribute("aria-expanded") === "true") button.click();
    }
}

function preference(video, player, r, {target, revision}) {
    const old = r.choice;
    if (old.action === "user" && (old.revision < 0 || old.revision === revision && target === old.target)) {
        old.revision = revision;
        old.target = target;
        return;
    }
    if (old.revision === revision && old.target === target) return;
    if (document.hidden || !visible(video)) return;
    const choice = {target, revision, action: "auto", formats: []};
    r.choice = choice;
    if (!target && !old.target) return; // Leave the adaptive player alone on first contact.
    choice.action = "readonly";
    requestFormat(video, player, choice).catch(() => {});
}

function observation(message) {
    const videos = [...document.querySelectorAll("video.html5-main-video")];
    const playable = videos.filter(video => video.readyState >= 2 && !video.ended &&
        playerFor(video) && !advertising(playerFor(video)));
    const video = playable.find(v => !v.paused && visible(v)) || playable.find(visible);
    if (!video || !video.videoHeight || !video.videoWidth) return "-";
    const r = observe(video);
    preference(video, playerFor(video), r, message);
    if (playerFor(video).querySelector(".ytp-settings-button")?.getAttribute("aria-expanded") === "true") {
        const open = options(playerFor(video));
        if (open.has(0) && formats(open).length) r.choice.formats = formats(open);
    }
    const q = video.getVideoPlaybackQuality?.();
    const drops = q && Number.isInteger(q.droppedVideoFrames) && Number.isInteger(q.totalVideoFrames) &&
        q.totalVideoFrames >= q.droppedVideoFrames && q.droppedVideoFrames >= 0;
    const duration = r.waitingMs + (r.waiting === null ? 0 : ms() - r.waiting);
    const sample = [video.videoHeight, video.videoWidth, r.first ?? "-", r.waits, duration, r.seeks,
        r.seekMs ?? "-", drops ? q.droppedVideoFrames : "-", drops ? q.totalVideoFrames : "-",
        r.choice.action, r.choice.formats.join(",") || "-"];
    if (["s", "d"].includes(message.series) && !document.hidden && !video.paused &&
        !video.seeking && r.seeking === null && video.playbackRate === 1 && visible(video))
        sample.push(message.series + r.stream);
    return sample.join(":");
}

extension.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== extension.runtime.id || message.read !== "playback" ||
        !Number.isInteger(message.revision) || ![0, ...levels].includes(message.target)) return;
    try {
        respond(observation(message));
    } catch {
        respond("-");
    }
});
