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
        (tab==L"connection" || tab==L"settings" || tab==L"mesh" || tab==L"zapret" || tab==L"flurux");
    const auto nonce = tab.rfind(L"chat-",0)==0 ? tab.substr(5) : tab;
    const bool package = argc==3 && operation==L"/flowseal" &&
        (tab==L"remove" || tab==L"chat-remove" || tab==L"rollback" || (nonce.size()==32 && nonce.find_first_not_of(L"0123456789abcdef")==std::wstring::npos));
    if (argc!=1 && !vpn && !select_tab && !package) return ERROR_INVALID_PARAMETER;
    const bool elevated = IsUserAnAdmin() != FALSE;
    if (package && !elevated) return ERROR_ELEVATION_REQUIRED;
    const bool ordinary = elevated && !package && !vpn && (select_tab || !flurux::ordinary_desktop());
    flurux::InstallLock install;
    const bool privileged = vpn || (elevated && !ordinary);
    if (privileged) {
        auto status = flurux::InstallStatus::unsafe_component;
        try {
            status = flurux::admin_tree(module, install);
        } catch (const std::exception&) {
            // An unreadable or incomplete runtime must never run elevated.
        }
        if (status != flurux::InstallStatus::ok) {
            DWORD code = ERROR_ACCESS_DENIED;
            const wchar_t* reason = L"Проверьте права папки установки и её родительских папок. Для системного VPN установите FLURUX в защищённую папку Program Files.";
            if (status == flurux::InstallStatus::unregistered) {
                code = ERROR_BAD_CONFIGURATION;
                reason = L"Windows Installer не подтвердил путь к FLURUX. Запустите установленную копию через «Пуск» или выберите «Восстановить» в установщике.";
            } else if (status == flurux::InstallStatus::unsafe_component) {
                code = ERROR_INVALID_SECURITY_DESCR;
                reason = L"Не удалось подтвердить защиту файлов FLURUX. Закройте приложение и нажмите «Восстановить» в установщике.";
            }
            // The maintenance caller already reports errors in the Zapret panel.
            if (!package) MessageBoxW(nullptr, reason, L"FLURUX · Системный VPN", MB_ICONERROR);
            return code;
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
    if(package) args+=L" --flowseal "+tab;
    else if(!tab.empty())args+=L" --tab "+tab;
    std::wstring environment;
    if(package){
        wchar_t win[MAX_PATH]{};
        if(!GetWindowsDirectoryW(win,MAX_PATH))return GetLastError();
        environment=L"PATH="+std::wstring(win)+L"\\System32";environment.push_back(0);
        environment+=L"SystemRoot="+std::wstring(win);environment.push_back(0);
        environment+=L"WINDIR="+std::wstring(win);environment.push_back(0);environment.push_back(0);
    }
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    DWORD error = ERROR_SUCCESS;
    if (ordinary) {
        flurux::OwnedHandle token;
        error = flurux::ordinary_token(token);
        if (!error) error = flurux::start_ordinary(token.value,python.c_str(),args,root.c_str(),child);
    } else if (!CreateProcessW(python.c_str(), args.data(), nullptr, nullptr, FALSE,
                               package ? CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW : 0, package ? environment.data() : nullptr, root.c_str(), &startup, &child)) {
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
    if(privileged){
        // Keep the directory pinned for later imports as well as interpreter startup.
        WaitForSingleObject(child.hProcess,INFINITE);
        if(!GetExitCodeProcess(child.hProcess,&error))error=GetLastError();
    }
    CloseHandle(child.hProcess);
    return error;
}
