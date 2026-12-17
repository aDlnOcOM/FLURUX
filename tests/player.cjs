// Exercise media timing and respect for user choices without a browser or real video IDs.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const handlers = {};
let listener, now = 0, expanded = false, submenu = false, available = true, clicks = [];
const visible = () => [1];
const callbacks = [];
const video = {
    tagName:"VIDEO", videoWidth:1920, videoHeight:1080, readyState:3, isConnected:true,
    getClientRects:visible, closest:()=>player,
    getVideoPlaybackQuality:()=>({totalVideoFrames:820,droppedVideoFrames:4}),
    requestVideoFrameCallback(fn) { callbacks.push(fn); }
};
const button = {
    getClientRects:visible, getAttribute:()=>String(expanded),
    click() { expanded=!expanded; submenu=false; }
};
const quality = {getClientRects:visible, querySelector:()=>({textContent:"Quality"}), click(){submenu=true;}};
const items = ["2160p Premium","1080p60","720p","Auto"].map(textContent=>({
    textContent, getAttribute:()=>null, getClientRects:()=>submenu ? [1] : [],
    closest:selector=>selector.includes("menuitemradio") ? items[2] : player,
    click(){ clicks.push(textContent); button.click(); }
}));
const player = {
    classList:{contains:()=>false},
    querySelector:name=>name.startsWith("video") ? video : available ? button:null,
    querySelectorAll:name=>name.includes("menuitemradio") ? items : [quality]
};
const document = {
    hidden:false,
    addEventListener(type,fn){handlers[type]=fn;},
    querySelectorAll:()=>[video]
};
const extension = {runtime:{id:"local", onMessage:{addListener(fn){listener=fn;}}}};
const script=fs.readFileSync(path.join(__dirname,"../src/route_manager/extension/video.js"),"utf8");
vm.runInNewContext(script,{document,crypto:require("node:crypto").webcrypto,chrome:extension,performance:{now:()=>now},setTimeout:fn=>queueMicrotask(fn)});
const read = (target,revision=0,series="")=>{
    let reply;
    listener({read:"playback",target,revision,series},{id:"local"},value=>{reply=value;});
    return reply;
};
const emit=(type,time)=>{now=time;handlers[type]({type,target:video});};
const flush=()=>new Promise(resolve=>setImmediate(resolve));
async function main(){
    emit("loadstart",0);
    emit("play",120);
    emit("waiting",160);
    emit("playing",300);
    now=350;
    callbacks.shift()();
    emit("waiting",400);
    emit("waiting",500);
    emit("playing",600);
    emit("seeking",660);
    emit("waiting",700);
    emit("seeked",800);
    now=960;
    callbacks.shift()();
    assert.equal(read(0),"1080:1920:230:1:200:1:300:4:820:auto:-");
    video.playbackRate=1;
    const active=read(0,0,"d");
    assert.match(active,/:d[0-9]{8}$/);
    assert.equal(active,read(0,0,"d"));
    video.paused=true;
    assert.equal(read(0,0,"d"), read(0));
    video.paused=false;
    document.hidden=true;
    handlers.visibilitychange();
    assert.equal(read(0,0,"s"), read(0));
    document.hidden=false;
    assert.notEqual(read(0,0,"d"),active);
    read(2160,1);
    await flush();
    assert.ok(read(2160,1).endsWith(":limited:1080,720"));
    assert.deepEqual(clicks,[]);
    read(720,2);
    await flush();
    assert.deepEqual(clicks,["720p"]);
    assert.ok(read(720,2).endsWith(":request:1080,720"));
    expanded=submenu=true;
    handlers.pointerdown({isTrusted:true,target:items[2]});
    button.click();
    emit("loadstart",2000);
    assert.ok(read(720,2).includes(":user:"));
    await flush();
    assert.deepEqual(clicks,["720p"]);
    read(0,3);
    await flush();
    assert.deepEqual(clicks,["720p","Auto"]);
    handlers["yt-navigate-start"]();
    available=false;
    read(1080,4);
    await flush();
    assert.ok(read(1080,4).endsWith(":readonly:-"));
    video.readyState=0;
    assert.equal(read(1080,4),"-");
    video.readyState=3;
    player.classList.contains=()=>true;
    assert.equal(read(1080,4),"-");
}
main().catch(error=>{console.error(error);process.exitCode=1;});
