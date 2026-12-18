-- Offline measurement on a verified, unpacked 2.0.0 base. Start in its bin directory.
-- This uses standard Lua only. The other two modules need the winws2 API, so compile
-- their source but do not execute them or try to reproduce packet processing.
local function noop() end
local function library()
    assert(loadfile("../lua/zapret-lib.lua", "t"))
    assert(loadfile("../lua/zapret-antidpi.lua", "t"))
end

local function blobs()
    local env = setmetatable({DLOG=noop}, {__index=_G})
    env._G = env
    assert(loadfile("../lua/blobs.lua", "t", env))()
    local files, bytes = 0, 0
    for _, value in pairs(env) do
        if type(value)=="string" then
            files = files + 1
            bytes = bytes + #value
        end
    end
    assert(files==27 and bytes==25584, "Unexpected data files")
end

local function measure(fn)
    collectgarbage("collect")
    local t = os.clock()
    for _ = 1, 40 do fn() end
    return (os.clock()-t)*1000/40
end
blobs()
library()
local data, code = {}, {}
for i = 1, 9 do
    if i % 2 == 1 then
        data[i],code[i] = measure(blobs),measure(library)
    else
        code[i],data[i] = measure(library),measure(blobs)
    end
end
table.sort(data)
table.sort(code)
io.write(string.format("%s, blobs median %.3f ms, library compilation median %.3f ms\n",
                       _VERSION, data[5], code[5]))
