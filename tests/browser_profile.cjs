// Run the actual extension against the Python loopback service with simulated WebExtension APIs.
"use strict";
const assert = require("node:assert/strict");
const {webcrypto} = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const [folder, address, job] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(path.join(folder, "manifest.json"), "utf8"));
const firefox = !!manifest.browser_specific_settings;
const read = name => fs.readFileSync(path.join(folder, name), "utf8");
const event = () => ({
    listeners: new Set(),
    addListener(fn) { this.listeners.add(fn); },
    removeListener(fn) { this.listeners.delete(fn); },
    hasListener(fn) { return this.listeners.has(fn); }
});
const storage = {code: "FLX1-" + "a4".repeat(32)};
const baseline = firefox ? {proxyType:"none"} : {mode:"direct"};
const mine = "controlled_by_this_extension";
let current = {levelOfControl:"controllable_by_this_extension", value:baseline};
let activeTabs = [], opened = 0, writes = 0, offline = false, releaseCount = 0;
const settings = {
    get: async () => current,
    set: async ({value,scope}) => {
        assert.equal(scope,"regular_only");
        assert.equal(value.mode,"pac_script");
        assert.equal(value.pacScript.mandatory,true);
        writes++;
        current = {levelOfControl:mine, value};
    },
    clear: async ({scope}) => {
        assert.equal(scope, "regular_only");
        releaseCount++;
        if (current.levelOfControl === mine)
            current = {levelOfControl:"controllable_by_this_extension",value:baseline};
    },
    onChange: event()
};
const proxy = {settings};
if (firefox) proxy.onRequest = event();
const api = {
    proxy,
    runtime: {onMessage:event()},
    alarms: {onAlarm:event(), create() {}},
    permissions: {contains: async ({origins}) => origins.every(h=>manifest.host_permissions.includes(h))},
    storage:{local:{
        get:async()=>storage, set:async data=>Object.assign(storage,data),
        remove:async keys=>keys.forEach(k=>delete storage[k])
    }},
    tabs:{
        onRemoved:event(),
        create:async ({url}) => {
            assert.equal(url,"https://www.youtube.com/");
            opened++;
            activeTabs=[{id:21,active:true}];
            return activeTabs[0];
        },
        query:async ({url})=>{
            assert.ok(url.includes("https://*.youtube.com/*"));
            assert.ok(!url.includes("<all_urls>"));
            return activeTabs;
        },
        sendMessage:async (id, request) => request.read==="playback"
            ? "1080:1920:540:2:1200:1:320:2:1600:readonly:1080,720" : "-"
    }
};
const context = vm.createContext({
    [firefox?"browser":"chrome"]:api, URL, TextEncoder, AbortSignal, crypto:webcrypto,
    setTimeout:()=>0, clearTimeout:()=>{}, fetch:async(url,options)=>{
        assert.equal(url,"http://127.0.0.1:47863/flurux/v1");
        assert.ok(!options.body.includes(storage.code));
        assert.ok(!options.body.includes("youtube"));
        if (offline) throw Error("offline");
        return fetch(address,options);
    }
});
const run = name=>vm.runInContext(read(name),context,{filename:name});
context.importScripts = run;
const call = text=>vm.runInContext(text,context);
async function main() {
    if (job === "watch") {
        current = {levelOfControl:"controlled_by_other_extensions",value:{mode:"fixed_servers"}};
        activeTabs = [{id:101,active:true}];
    }
    if (firefox) {
        delete context.importScripts;
        for (const name of manifest.background.scripts) run(name);
    } else run(manifest.background.service_worker);
    if (job === "watch") {
        for (let i=0; i<3; i++) {
            await new Promise(resolve=>setTimeout(resolve,25));
            await call("refresh()");
        }
        assert.equal(call("lastLabel"), "watch");
        assert.equal(opened, 0);
        assert.equal(writes, 0);
        assert.equal(releaseCount, 0);
        assert.equal(call("installed"), 0);
        if (firefox) assert.equal(proxy.onRequest.listeners.size, 0);
        return;
    }
    for (let i=0; !opened && i<80; i++) {
        await new Promise(resolve=>setTimeout(resolve,25));
        await call("refresh()");
    }
    assert.equal(opened,1,storage.status);
    assert.equal(call("installed"),19051);
    assert.equal(storage.pendingProxy, firefox ? undefined : true);
    const check = url=>{
        if (firefox) {
            const handler = [...proxy.onRequest.listeners][0];
            const choice=handler({url});
            const decision=choice?.[0];
            if (decision) {
                assert.equal(choice[1],null);
                assert.equal(decision.type,"socks");
                assert.equal(decision.proxyDNS,true);
                assert.equal(decision.host,"127.0.0.1");
                assert.equal(decision.port,19051);
            }
            assert.equal(handler({url,incognito:true}),undefined);
            return !!decision;
        }
        const pac=current.value.pacScript.data;
        const result=vm.runInNewContext(pac + "\nFindProxyForURL(url,host)",{url,host:new URL(url).hostname});
        assert.ok(["DIRECT","SOCKS5 127.0.0.1:19051"].includes(result));
        return result!=="DIRECT";
    };
    for (const host of ["youtube.com","www.youtube.com","m.youtube.com","youtu.be","www.youtube-nocookie.com",
        "i.ytimg.com","rr1.example.googlevideo.com","youtubei.googleapis.com","youtube.googleapis.com"])
        assert.ok(check("https://"+host+"/watch"),host);
    for (const host of ["example.net","discord.com","cdn.discordapp.com","google.com","notyoutube.com",
        "youtube.com.example.org","youtubei.googleapis.com.evil.org","not.youtubegoogleapis.com",
        "ytimg.com.example.org","x.youtubei.googleapis.com","127.0.0.1"])
        assert.ok(!check("https://"+host+"/"),host);
    assert.ok(!check("http://www.youtube.com/"));
    activeTabs.push({id:22});
    activeTabs.shift();
    await call("refresh()");
    assert.equal(call("installed"),19051);
    assert.equal(writes,firefox ? 0:1);
    if (job==="conflict") {
        current={levelOfControl:"controlled_by_other_extensions",value:{mode:"fixed_servers"}};
    } else if (job==="offline") offline=true;
    else activeTabs=[];
    await call("refresh()");
    assert.equal(call("installed"),0);
    assert.equal(storage.pendingProxy, undefined);
    assert.equal(opened,1);
    if (firefox) assert.equal(proxy.onRequest.listeners.size,0);
    else assert.equal(releaseCount,1);
    assert.equal(current.value.mode,job==="conflict"?"fixed_servers":baseline.mode);
}
main().catch(err=>{ console.error(err); process.exitCode=1; });
