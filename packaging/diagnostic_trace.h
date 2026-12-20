#pragma once
#include <windows.h>
#include <array>
#include <ctime>

// Shared with route_manager/startup.py. This format cannot hold paths or error text.
// Only Setup renders it. No entry is ever used to select a file or perform an action.
namespace diagnostic {
constexpr wchar_t key[] = L"Software\\FLURUX Dev\\Diagnostics";
constexpr DWORD magic = 0x31584446; // FDX1
constexpr DWORD lifetime = 7 * 86400;
constexpr const wchar_t* slots[] = { L"Setup", L"Launcher", L"VpnLauncher", L"Desktop", L"Vpn", L"DesktopFault", L"VpnFault" };
enum class Action : DWORD { Install=1, Repair, Update, Remove, Cleanup, Desktop, Vpn };
enum class Step : DWORD {
    Prepare=1, Payload, Begin, Registration, Remove, RemoveSource, CheckRemoved,
    Install, CheckRegistration, Verify, Cleanup, CheckCleanup, Commit, Rollback,
    Shortcuts, FinalCheck, Result, RollbackCheck,
    Location=30, Trust, Elevation, Create, ChildExit,
    Python=40, Instance, GuiImport, Tk, Settings, Widgets, Ready, Callback, Thread, Exit
};
enum class Kind : DWORD { Started, Check, MSI, Windows, Exit, Python, Internal };
struct Entry { DWORD step, kind, code, ms; };
struct Snapshot {
    DWORD signature=magic, seconds=0, action=0, count=0, major=0, minor=0, patch=0;
    std::array<Entry,32> entries{};
};
static_assert(sizeof(Snapshot)==540);

inline bool enabled() noexcept {
    DWORD off=0, size=sizeof(off);
    const LONG rc=RegGetValueW(HKEY_CURRENT_USER,key,L"NoHistory",RRF_RT_REG_DWORD,
                               nullptr,&off,&size);
    return rc==ERROR_FILE_NOT_FOUND || rc==ERROR_PATH_NOT_FOUND ||
           (rc==ERROR_SUCCESS && !off);
}
inline bool valid(const Snapshot& value, DWORD size, DWORD now) noexcept {
    return size==sizeof(Snapshot) && value.signature==magic && value.count>0 &&
        value.count<=value.entries.size() && value.action>=1 && value.action<=7 &&
        value.seconds<=now && now-value.seconds<=lifetime &&
        value.major<=9999 && value.minor<=9999 && value.patch<=9999;
}

struct Trace {
    Snapshot data{};
    const wchar_t* slot;
    ULONGLONG start=GetTickCount64();

    explicit Trace(const wchar_t* target=nullptr) noexcept : slot(target) {
#ifdef FLURUX_VERSION_PARTS
        constexpr DWORD version[]={FLURUX_VERSION_PARTS};
        data.major=version[0]; data.minor=version[1]; data.patch=version[2];
#endif
    }

    void action(Action name) noexcept { data.action=static_cast<DWORD>(name); }

    void note(Step step,Kind kind=Kind::Started,DWORD code=0) noexcept {
        if (!data.action) return;
        const DWORD last=GetLastError();
        data.seconds=static_cast<DWORD>(std::time(nullptr));
        // Replace a pending marker only after the API has returned.
        if (data.count && data.entries[data.count-1].step==static_cast<DWORD>(step) &&
            data.entries[data.count-1].kind==0 && kind!=Kind::Started) --data.count;
        if (data.count<data.entries.size())
            data.entries[data.count++]={static_cast<DWORD>(step),static_cast<DWORD>(kind),
                                        code,static_cast<DWORD>(GetTickCount64()-start)};
        if (slot && enabled())
            RegSetKeyValueW(HKEY_CURRENT_USER,key,slot,REG_BINARY,&data,sizeof(data));
        SetLastError(last);
    }
    UINT result(Step step,Kind kind,UINT code) noexcept {
        note(step,kind,code);
        return code;
    }
};
} // namespace diagnostic
