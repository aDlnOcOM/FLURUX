// Offline regression tests. No installer, registry or file operations on the installed product.
// cl /std:c++17 /utf-8 /EHsc /W4 /DUNICODE /D_UNICODE diagnostic_trace.cpp msi.lib advapi32.lib user32.lib
#include <windows.h>
#include <msi.h>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <string>

namespace fixture {
struct Installer {
    UINT begin=0, remove=0, install=0, commit=0, rollback=0;
    bool registered=true, present=false, verified=true;
};
static Installer state;
static UINT product_info(LPCWSTR,LPCWSTR,MSIINSTALLCONTEXT,LPCWSTR,LPWSTR buffer,LPDWORD size) {
    if (!state.registered) return ERROR_UNKNOWN_PRODUCT;
    wcscpy_s(buffer,*size,L"0.8.2");
    return ERROR_SUCCESS;
}
static UINT begin_transaction(LPCWSTR,DWORD,MSIHANDLE*,HANDLE*) { return state.begin; }
static UINT end_transaction(int op) {
    return op==MSITRANSACTIONSTATE_COMMIT ? state.commit : state.rollback;
}
static UINT remove_product(LPCWSTR,int,INSTALLSTATE,LPCWSTR) {
    if (!state.remove) state.registered=false;
    return state.remove;
}
static UINT install_product(LPCWSTR,LPCWSTR args) {
    if (wcsstr(args,L"REMOVE=ALL")) { state.registered=false; return 0; }
    if (!state.install) state.registered=true;
    return state.install;
}
}
#define MsiBeginTransactionW fixture::begin_transaction
#define MsiEndTransaction fixture::end_transaction
#define MsiConfigureProductExW fixture::remove_product
#define MsiInstallProductW fixture::install_product
#define MsiGetProductInfoExW fixture::product_info
#include "../../packaging/maintenance.h"
#undef MsiGetProductInfoExW
#undef MsiBeginTransactionW
#undef MsiEndTransaction
#undef MsiConfigureProductExW
#undef MsiInstallProductW
#include "../../packaging/diagnostic_report.h"

using namespace diagnostic;
using fixture::state;
static void test_events() {
    using namespace installer_events;
    Values sys, data;
    sys.count=EvtSystemPropertyIdEND;
    data.count=5;
    auto field=[](EVT_VARIANT& row,const wchar_t* value) {
        row.Type=EvtVarTypeString;
        row.StringVal=value;
    };
    field(sys.fields[EvtSystemProviderName],L"MsiInstaller");
    sys.fields[EvtSystemEventID].Type=EvtVarTypeUInt16;
    sys.fields[EvtSystemEventID].UInt16Val=1033;
    sys.fields[EvtSystemTimeCreated].Type=EvtVarTypeFileTime;
    constexpr ULONGLONG now=1000ULL*10000000;
    sys.fields[EvtSystemTimeCreated].FileTimeVal=now;
    field(data.fields[0],L"Unrelated");
    field(data.fields[1],L"C:\\secret");
    field(data.fields[2],L"secret");
    field(data.fields[3],L"3010");
    field(data.fields[4],L"FLURUX");
    std::wstring report;
    assert(append(report,sys,data,now) && report.empty());
    field(data.fields[0],L"FLURUX");
    assert(append(report,sys,data,now) && report.empty());
    field(data.fields[0],L"FLURUX Dev");
    assert(append(report,sys,data,now));
    assert(report.find(L"1033 · код MSI 3010")!=std::wstring::npos);
    assert(report.find(L"secret")==std::wstring::npos);
    report.clear();
    assert(append(report,sys,data,2*now) && report.empty());
    assert(append(report,sys,data,now-1) && report.empty());
    field(data.fields[3],L"3010 secret");
    assert(!append(report,sys,data,now) && report.empty());
    field(data.fields[3],L"4294967296");
    assert(!append(report,sys,data,now) && report.empty());
    data.fields[3].Type=EvtVarTypeUInt32;
    data.fields[3].UInt32Val=0;
    sys.fields[EvtSystemEventID].UInt16Val=1034;
    assert(append(report,sys,data,now) && report.find(L"Удаление")!=std::wstring::npos);
    sys.fields[EvtSystemEventID].UInt16Val=1035;
    assert(append(report,sys,data,now) && report.find(L"Изменение конфигурации")!=std::wstring::npos);
    sys.fields[EvtSystemEventID].UInt16Val=1036;
    assert(!append(report,sys,data,now));
    sys.fields[EvtSystemEventID].UInt16Val=1033;
    data.count=3;
    assert(!append(report,sys,data,now));
    assert(wcsstr(reason(ERROR_ACCESS_DENIED),L"Нет прав"));
    assert(wcsstr(reason(ERROR_TIMEOUT),L"истекло"));
}
static std::wstring simulate(UINT expected, bool remove=false) {
    Trace trace;
    trace.action(remove ? Action::Remove : Action::Update);
    const maintenance::Request request{L"fixture",L"C:\\fixture.msi",L"C:\\FLURUX-test",
        state.registered,remove,true};
    auto result=maintenance::apply(request, []{return state.registered;},
        []{return state.present;}, []{return state.verified;},trace);
    assert(result==expected);
    trace.note(Step::Result,Kind::Internal,result);
    return describe(trace.data,sizeof(Snapshot),trace.data.seconds);
}

int wmain(int argc,wchar_t** argv) {
    test_events();
    {
        Trace drift;
        drift.action(Action::Update);
        drift.note(Step::Rollback,Kind::MSI,ERROR_SUCCESS);
        const maintenance::Request request{L"fixture",L"C:\\fixture.msi",L"C:\\FLURUX-test",true,false,true};
        assert(maintenance::check_rollback(drift,request,L"0.8.1",MSIINSTALLCONTEXT_MACHINE)==ERROR_BAD_CONFIGURATION);
        assert(describe(drift.data,sizeof(Snapshot),drift.data.seconds).find(L"Прежняя регистрация MSI не подтверждена")!=std::wstring::npos);
        drift.note(Step::Rollback,Kind::MSI,ERROR_SUCCESS);
        assert(maintenance::check_rollback(drift,request,L"0.8.2",MSIINSTALLCONTEXT_MACHINE)==ERROR_SUCCESS);
    }
    auto success=simulate(0);
    assert(success.find(L"Фиксация изменений · MSI 0")!=std::wstring::npos);
    assert(success.find(L"Откат")==std::wstring::npos);
    state={}; state.install=ERROR_SUCCESS_REBOOT_REQUIRED;
    auto restart=simulate(ERROR_INSTALL_SUSPEND);
    assert(restart.find(L"Установка пакета · MSI 3010")<restart.find(L"Откат изменений"));
    assert(restart.find(L"Откат изменений · MSI 0")<restart.find(L"FLURUX 1604"));
    assert(restart.find(L"приостановлена")!=std::wstring::npos);
    state={}; state.remove=ERROR_INSTALL_SOURCE_ABSENT;
    auto recovered=simulate(0);
    assert(recovered.find(L"MSI 1612")<recovered.find(L"Удаление с исходным пакетом · MSI 0"));
    assert(recovered.find(L"Удаление с исходным пакетом · MSI 0")!=std::wstring::npos);
    state={}; state.verified=false; state.rollback=ERROR_INSTALL_FAILURE;
    auto broken=simulate(ERROR_INVALID_DATA);
    assert(broken.find(L"проверка 13")<broken.find(L"Откат изменений · MSI 1603"));
    assert(broken.find(L"Откат изменений · MSI 1603")<broken.find(L"FLURUX 13"));
    state={}; state.begin=ERROR_INSTALL_ALREADY_RUNNING;
    auto busy=simulate(ERROR_INSTALL_ALREADY_RUNNING);
    assert(busy.find(L"MSI 1618")!=std::wstring::npos && busy.find(L"Откат")==std::wstring::npos);
    state={}; state.install=ERROR_INSTALL_USEREXIT;
    assert(simulate(ERROR_INSTALL_USEREXIT).find(L"MSI 1602 · отменено")!=std::wstring::npos);
    state={}; state.commit=ERROR_INSTALL_FAILURE;
    assert(simulate(ERROR_INSTALL_FAILURE).find(L"Откат изменений · MSI 0")!=std::wstring::npos);
    state={}; state.commit=ERROR_SUCCESS_REBOOT_REQUIRED;
    assert(simulate(ERROR_SUCCESS_REBOOT_REQUIRED).find(L"Откат")==std::wstring::npos);
    state={}; state.present=true; state.registered=false;
    auto leftover=simulate(ERROR_INVALID_DATA,true);
    assert(leftover.find(L"Проверка удаления · проверка 13")!=std::wstring::npos);
    state={}; assert(simulate(0,true).find(L"Установка пакета")==std::wstring::npos);
    Trace interrupted;
    interrupted.action(Action::Desktop);
    interrupted.note(Step::GuiImport,Kind::Check);
    interrupted.note(Step::Tk);
    auto snapshot=interrupted.data;
    const DWORD now=snapshot.seconds;
    assert(describe(snapshot,sizeof(snapshot),now).find(L"Последний успешный шаг — Загрузка модулей")!=std::wstring::npos);
    assert(!valid(snapshot,sizeof(snapshot)-1,now));
    assert(!valid(snapshot,sizeof(snapshot),now+lifetime+1));
    assert(!valid(snapshot,sizeof(snapshot),now-1));
    snapshot.count=33;
    assert(!valid(snapshot,sizeof(snapshot),now));
    snapshot.count=1; snapshot.entries[0].kind=99;
    assert(describe(snapshot,sizeof(snapshot),now).find(L"Неизвестный формат")!=std::wstring::npos);
    snapshot.signature=0;
    assert(!valid(snapshot,sizeof(snapshot),now));
    if (argc>1) {
        std::ifstream input(argv[1],std::ios::binary);
        input.read(reinterpret_cast<char*>(&snapshot),sizeof(snapshot));
        assert(input && input.peek()==EOF);
        auto python=describe(snapshot,sizeof(snapshot),now);
        assert(python.find(L"Загрузка модулей интерфейса · ошибка загрузки модуля")!=std::wstring::npos);
        assert(python.find(L"secret")==std::wstring::npos);
        if (argc>2) {
            std::wstring example=L"\uFEFFFLURUX · Пример отчёта по двум имитациям отказа\r\n\r\n"+restart+L"\r\n"+python;
            std::ofstream file(argv[2],std::ios::binary);
            file.write(reinterpret_cast<const char*>(example.data()),example.size()*sizeof(wchar_t));
            assert(file.good());
        }
    }
    std::puts("Setup transaction traces and report validation OK.");
    return 0;
}
