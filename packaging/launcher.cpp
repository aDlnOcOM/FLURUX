#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
#include <string>
#include "admin_location.h"
#include <shellapi.h>
#include "ordinary_token.h"

// Keeping the interpreter as a separate, isolated process also supports the
// existing MASQUE worker protocol (pythonw -I script.py client -).
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    wchar_t module[32768]{};
    if (!GetModuleFileNameW(nullptr, module, ARRAYSIZE(module))) return 1;
    const auto root = std::filesystem::path(module).parent_path();
    const auto runtime = root / L"runtime";
    int argc=0;
    auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if(!argv)return ERROR_INVALID_PARAMETER;
    std::wstring operation=argc>=2?argv[1]:L"", tab=argc==3?argv[2]:L"";
    LocalFree(argv);
    const bool vpn = argc==2 && operation==L"/system";
    const bool select_tab = argc==3 && (operation==L"/ordinary" || operation==L"/open") &&
        (tab==L"connection" || tab==L"settings" || tab==L"mesh" || tab==L"zapret");
    if (argc!=1 && !vpn && !select_tab) return ERROR_INVALID_PARAMETER;
    const bool elevated = IsUserAnAdmin() != FALSE;
    const bool ordinary = elevated && !vpn && (select_tab || !flurux::ordinary_desktop());
    if (vpn || (elevated && !ordinary)) {
        try {
            if (!flurux::admin_tree(root)) throw std::runtime_error("permissions");
        } catch (...) {
            MessageBoxW(nullptr, L"Для системного VPN требуется каталог установки с правами записи только у администраторов. Откройте FLURUX с обычными правами или восстановите установку в защищённой папке.", L"FLURUX", MB_ICONERROR);
            return ERROR_ACCESS_DENIED;
        }
    }
    if (vpn && !elevated) {
        SHELLEXECUTEINFOW request{sizeof(request)};
        request.fMask=SEE_MASK_NOASYNC;
        request.lpVerb=L"runas"; request.lpFile=module; request.lpParameters=L"/system";
        request.lpDirectory=root.c_str(); request.nShow=SW_SHOWNORMAL;
        if (ShellExecuteExW(&request)) return 0;
        DWORD error=GetLastError();
        if (error!=ERROR_CANCELLED)
            MessageBoxW(nullptr,L"Windows не удалось открыть окно системного VPN.",L"FLURUX",MB_ICONERROR);
        return error;
    }
    const auto python = runtime / L"pythonw.exe";
    const auto entry = root / L"run.pyw";
    SetEnvironmentVariableW(L"TCL_LIBRARY", (runtime / L"tcl/tcl8.6").c_str());
    SetEnvironmentVariableW(L"TK_LIBRARY", (runtime / L"tcl/tk8.6").c_str());
    SetEnvironmentVariableW(L"TCLLIBPATH", nullptr);
    std::wstring args = L"\"" + python.wstring() + L"\" -I -B \"" + entry.wstring() + L"\"";
    if(!tab.empty())args+=L" --tab "+tab;
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    DWORD error = ERROR_SUCCESS;
    if (ordinary) {
        flurux::OwnedHandle token;
        error = flurux::ordinary_token(token);
        if (!error) error = flurux::start_ordinary(token.value,python.c_str(),args,root.c_str(),child);
    } else if (!CreateProcessW(python.c_str(), args.data(), nullptr, nullptr, FALSE,
                               0, nullptr, root.c_str(), &startup, &child)) {
        error=GetLastError();
    }
    if (error) {
        std::wstring message = ordinary ? L"Windows не удалось открыть обычное окно этой учётной записи."
                                       : L"Не удалось запустить FLURUX. Проверьте установку.";
        message += L" Код Windows: " + std::to_wstring(error);
        MessageBoxW(nullptr,message.c_str(),L"FLURUX",MB_ICONERROR);
        return error;
    }
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return 0;
}
