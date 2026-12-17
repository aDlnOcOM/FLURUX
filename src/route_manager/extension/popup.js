"use strict";
const api = globalThis.browser || globalThis.chrome;
const field = id => document.getElementById(id);
async function show() {
    const {code, status} = await api.storage.local.get(["code", "status"]);
    field("pair").hidden = !!code;
    for (const id of ["copy", "forget", "check"]) field(id).hidden = !code;
    field("status").textContent = code ? status || "Запустите резерв в FLURUX" : "Профиль не связан";
    field("copy").onclick = async () => {
        try {
            await navigator.clipboard.writeText(code);
            field("status").textContent = "Код скопирован. Вставьте его в FLURUX.";
        } catch {
            field("status").textContent = "Браузер не разрешил копирование.";
        }
    };
}
for (const op of ["pair", "forget", "check"]) {
    field(op).onclick = async () => {
        try {
            if (!await api.runtime.sendMessage({op})) throw Error("unavailable");
            await show();
        } catch {
            field("status").textContent = "Не удалось связаться с расширением.";
        }
    };
}
api.storage.onChanged.addListener(show);
show();
