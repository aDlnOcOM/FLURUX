// Read the Windows Installer's structured fields only on an explicit user request.
#pragma once
#include <windows.h>
#include <winevt.h>
#include <memory>
#include <string>
#include <string_view>
#pragma comment(lib,"wevtapi.lib")

namespace installer_events {
struct Handle {
    EVT_HANDLE value;
    explicit Handle(EVT_HANDLE h) : value(h) {}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    ~Handle() { if (value) EvtClose(value); }
};

struct Values {
    static constexpr DWORD bytes=64*1024;
    std::unique_ptr<EVT_VARIANT[]> fields=std::make_unique<EVT_VARIANT[]>(bytes/sizeof(EVT_VARIANT));
    DWORD count=0;

    bool read(const Handle& context, const Handle& event) {
        DWORD size=0;
        return EvtRender(context.value,event.value,EvtRenderEventValues,bytes,fields.get(),
                         &size,&count) && count<=bytes/sizeof(EVT_VARIANT);
    }
    std::wstring_view text(DWORD i) const {
        if (i>=count || fields[i].Type!=EvtVarTypeString || !fields[i].StringVal) return {};
        return fields[i].StringVal;
    }
};

inline bool number(std::wstring_view text, DWORD& result) {
    if (text.empty() || text.size()>10) return false;
    ULONGLONG value=0;
    for (auto c : text) {
        if (c<L'0' || c>L'9') return false;
        value=value*10+(c-L'0');
    }
    if (value>MAXDWORD) return false;
    result=static_cast<DWORD>(value);
    return true;
}

// Do not export product strings, event XML, account names, or the message body.
inline bool append(std::wstring& report, const Values& system, const Values& data,
                   ULONGLONG now) {
    if (system.count<=EvtSystemTimeCreated ||
        system.text(EvtSystemProviderName)!=L"MsiInstaller" ||
        system.fields[EvtSystemEventID].Type!=EvtVarTypeUInt16 ||
        system.fields[EvtSystemTimeCreated].Type!=EvtVarTypeFileTime) return false;
    const auto id=system.fields[EvtSystemEventID].UInt16Val;
    if (id<1033 || id>1035) return false;
    const auto when=system.fields[EvtSystemTimeCreated].FileTimeVal;
    if (when>now || now-when>900ULL*10000000) return true;
    if (data.text(0).empty()) return false;
    if (data.text(0)!=L"FLURUX Dev") return true;
    if (data.text(4)!=L"FLURUX") return false;
    DWORD status=0;
    if (data.fields[3].Type==EvtVarTypeUInt32) status=data.fields[3].UInt32Val;
    else if (!number(data.text(3),status)) return false;
    const wchar_t* action=id==1033 ? L"Установка" : id==1034 ? L"Удаление" : L"Изменение конфигурации";
    report+=std::wstring(action)+L" · событие "+std::to_wstring(id)+L" · код MSI "+
        std::to_wstring(status)+L" · "+std::to_wstring((now-when)/10000000)+L" с назад\r\n";
    return true;
}

inline const wchar_t* reason(DWORD code) {
    if (code==ERROR_ACCESS_DENIED) return L"Нет прав на чтение журнала Application.\r\n";
    if (code==ERROR_TIMEOUT || code==WAIT_TIMEOUT) return L"Время проверки истекло.\r\n";
    if (code==ERROR_EVT_CHANNEL_NOT_FOUND) return L"Журнал Application отсутствует.\r\n";
    return L"Не удалось прочитать события Windows Installer.\r\n";
}

inline std::wstring query() {
    constexpr auto filter=L"*[System[Provider[@Name='MsiInstaller'] and "
        L"(EventID=1033 or EventID=1034 or EventID=1035) and "
        L"TimeCreated[timediff(@SystemTime)<=900000]] and EventData[Data='FLURUX']]";
    const auto start=GetTickCount64();
    Handle events(EvtQuery(nullptr,L"Application",filter,EvtQueryChannelPath|EvtQueryReverseDirection));
    if (!events.value) return reason(GetLastError());
    Handle system(EvtCreateRenderContext(0,nullptr,EvtRenderContextSystem));
    if (!system.value) return reason(GetLastError());
    Handle data(EvtCreateRenderContext(0,nullptr,EvtRenderContextUser));
    if (!data.value) return reason(GetLastError());
    FILETIME fileTime{};
    GetSystemTimeAsFileTime(&fileTime);
    const auto now=(static_cast<ULONGLONG>(fileTime.dwHighDateTime)<<32)|fileTime.dwLowDateTime;
    Values header, fields;
    bool incomplete=false;
    std::wstring report;
    for (int i=0; i<=50; ++i) {
        if (GetTickCount64()-start>=5000) {
            report+=reason(ERROR_TIMEOUT);
            break;
        }
        EVT_HANDLE raw=nullptr;
        DWORD returned=0;
        if (!EvtNext(events.value,1,&raw,500,0,&returned)) {
            const auto code=GetLastError();
            if (code!=ERROR_NO_MORE_ITEMS) report+=reason(code);
            break;
        }
        Handle event(raw);
        if (i==50) {
            report+=L"Показаны результаты проверки последних 50 записей.\r\n";
            break;
        }
        if (!header.read(system,event) || !fields.read(data,event) || !append(report,header,fields,now))
            incomplete=true;
    }
    if (incomplete) report+=L"Часть событий имеет неизвестный формат или превышает лимит размера.\r\n";
    if (report.empty()) report=L"За 15 минут совпадений не найдено. Причина сбоя неизвестна.\r\n";
    return report;
}
} // namespace installer_events
