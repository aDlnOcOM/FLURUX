#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
#include <string>
#include "admin_location.h"
#include <shellapi.h>
#include "ordinary_token.h"
#include "diagnostic_trace.h"

#include <commctrl.h>
#pragma comment(lib, "comctl32.lib")
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

#ifndef FLURUX_COMPONENTS
#include "session_consent.h"
#include <consent_pins.h>

static flurux::consent::Reply approved_helper(const flurux::consent::Session& session,
        const PROCESS_INFORMATION& ui, const std::filesystem::path& root, DWORD pid,
        const flurux::consent::Request& request) try {
    if (!request.question) return {ERROR_INVALID_PARAMETER};
    flurux::OwnedHandle client;
    client.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_DUP_HANDLE, FALSE, pid);
    const auto expected = root / L"runtime" / (pid == ui.dwProcessId ? L"pythonw.exe" : L"python.exe");
    if (!client.value || !session.requester(client.value, ui, expected)) return {ERROR_ACCESS_DENIED};
    flurux::consent::Prompt prompt{ui.hProcess, client.value};
    if (!prompt.approve(request)) return {ERROR_CANCELLED};

    flurux::InstallLock install, security;
    if (flurux::helper_rights()) return {ERROR_ELEVATION_REQUIRED};
    if (flurux::admin_tree(root / L"FLURUX.exe", install) != flurux::InstallStatus::ok)
        return {ERROR_BAD_CONFIGURATION};
    auto exe = root / L"FLURUX-Components.exe";
    if (!request.components) {
        PWSTR known = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &known)))
            return {ERROR_PATH_NOT_FOUND};
        exe = std::filesystem::path(known) / L"FLURUX Dev" / L"Security" / L"FluruxGuard.exe";
        CoTaskMemFree(known);
        if (!security.check_directories(exe.parent_path())) return {ERROR_INVALID_SECURITY_DESCR};
    }
    inventory::Algorithm sha;
    if (!flurux::trustworthy(exe, false) ||
        BCryptOpenAlgorithmProvider(&sha.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
        !inventory::matches(exe, sha.value, request.components ? componentsSize : guardSize,
                            request.components ? componentsDigest : guardDigest))
        return {ERROR_INVALID_IMAGE_HASH};
    if (!prompt.active()) return {ERROR_CANCELLED};

    std::wstring line = L"\"" + exe.wstring() + L"\" " + request.parameters;
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(exe.c_str(), line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, exe.parent_path().c_str(), &startup, &child)) return {GetLastError()};
    flurux::OwnedHandle worker, thread;
    worker.value = child.hProcess;
    thread.value = child.hThread;
    HANDLE waitOnly = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), worker.value, client.value, &waitOnly,
                         SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0))
        return {GetLastError()};
    return {0, reinterpret_cast<ULONG_PTR>(waitOnly)};
} catch (...) {
    return {ERROR_INVALID_DATA};
}

#else
static DWORD choose_package(std::wstring& target) {
    // Only these two fixed operations can be chosen. No paths, commands or URLs
    // from the client enter the interactive repair process.
    constexpr int normal = 101, separate = 102;
    const TASKDIALOG_BUTTON choices[] = {
        {normal, L"Zapret\nУстановить или восстановить основной пакет Flowseal 2.0.0"},
        {separate, L"Zapret-FLURUX\nУстановить или восстановить отдельную базу Flowseal 2.0.0"}
    };
    TASKDIALOGCONFIG dialog{};
    dialog.cbSize = sizeof(dialog);
    dialog.dwFlags = TDF_USE_COMMAND_LINKS | TDF_ALLOW_DIALOG_CANCELLATION;
    dialog.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    dialog.pszWindowTitle = L"FLURUX · Компоненты";
    dialog.pszMainInstruction = L"Какой пакет установить?";
    dialog.pszContent = L"Остановите Zapret перед установкой. Выберите один пакет. FLURUX проверит архив перед заменой файлов. В Full-STANDALONE используется локальная копия.";
    dialog.cButtons = ARRAYSIZE(choices);
    dialog.pButtons = choices;
    dialog.nDefaultButton = IDCANCEL;
    int choice = IDCANCEL;
    const auto result = TaskDialogIndirect(&dialog, &choice, nullptr, nullptr);
    if (FAILED(result)) return ERROR_GEN_FAILURE;
    if (choice != normal && choice != separate) return ERROR_CANCELLED;
    target = choice == normal ? L"flow-prepare" : L"chat-prepare";
    return ERROR_SUCCESS;
}
#endif

enum class Request { desktop, tab, vpn, maintenance, prepare_base };
static int launch(Request requestType, const std::wstring& tab);

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc=0;
    auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if(!argv)return ERROR_INVALID_PARAMETER;
    std::wstring operation=argc>=2?argv[1]:L"", tab=argc==3?argv[2]:L"";
    LocalFree(argv);
#ifdef FLURUX_COMPONENTS
    if (argc==1) return launch(Request::prepare_base, L"");
    if (argc!=3 || operation!=L"/flowseal") return ERROR_INVALID_PARAMETER;
    const auto nonce = tab.rfind(L"chat-",0)==0 ? tab.substr(5) : tab;
    if (tab==L"remove" || tab==L"chat-remove" || tab==L"rollback" ||
        (nonce.size()==32 && nonce.find_first_not_of(L"0123456789abcdef")==std::wstring::npos))
        return launch(Request::maintenance, tab);
#else
    if (argc==1) return launch(Request::desktop, L"");
    if (argc==2 && operation==L"/software") return launch(Request::desktop, L"software");
    if (argc==2 && operation==L"/system") return launch(Request::vpn, L"");
    if (argc==3 && (operation==L"/ordinary" || operation==L"/open") &&
        (tab==L"connection" || tab==L"settings" || tab==L"mesh" || tab==L"zapret" || tab==L"flurux"))
        return launch(Request::tab, tab);
#endif
    return ERROR_INVALID_PARAMETER;
}

// The protected component helper cannot start the desktop or select a GUI tab.
static int launch(Request requestType, const std::wstring& tab) {
    using namespace diagnostic;
    const bool vpn = requestType==Request::vpn;
    Trace trace(slots[vpn ? 2 : 1]);
    if (requestType==Request::desktop || requestType==Request::tab || vpn)
        trace.action(vpn ? Action::Vpn : Action::Desktop);
    wchar_t module[32768]{};
    if (!GetModuleFileNameW(nullptr, module, ARRAYSIZE(module))) {
        trace.note(Step::Location,Kind::Windows,GetLastError());
        return 1;
    }
    trace.note(Step::Location,Kind::Check);
    const auto root = std::filesystem::path(module).parent_path();
    const auto runtime = root / L"runtime";
    const bool interactive = requestType==Request::prepare_base;
    const bool package = interactive || requestType==Request::maintenance;
    const bool select_tab = requestType==Request::tab;
#ifdef FLURUX_COMPONENTS
    if (!package) return ERROR_INVALID_PARAMETER;
    const DWORD rights = flurux::helper_rights();
    const bool elevated = rights == ERROR_SUCCESS;
    if (!elevated) {
        if (interactive) MessageBoxW(nullptr,
            L"Не удалось подтвердить права администратора. Запустите FLURUX-Components.exe из папки установки через «Запуск от имени администратора». Если ошибка повторится, обратитесь к администратору.",
            L"FLURUX · Компоненты", MB_ICONERROR);
        return rights;
    }
#else
    if (package) return ERROR_INVALID_PARAMETER;
    const bool elevated = IsUserAnAdmin() != FALSE;
#endif
    const bool ordinary = elevated && !package && !vpn && (select_tab || !flurux::ordinary_desktop());
    flurux::InstallLock install;
    const bool privileged = vpn || (elevated && !ordinary);
    if (privileged) {
        trace.note(Step::Trust);
        auto status = flurux::InstallStatus::unsafe_component;
        try {
            status = flurux::admin_tree(package ? root / L"FLURUX.exe" : std::filesystem::path(module), install);
            if (package && status==flurux::InstallStatus::ok && !flurux::trustworthy(module,false))
                status = flurux::InstallStatus::unsafe_component;
        } catch (const std::exception&) {
            // An unreadable or incomplete runtime must never run elevated.
            status = flurux::InstallStatus::unsafe_component;
        }
        if (status != flurux::InstallStatus::ok) {
            DWORD code = ERROR_ACCESS_DENIED;
            const wchar_t* reason = L"Проверьте права папки установки и её родительских папок. Установите FLURUX в защищённую папку Program Files.";
            if (status == flurux::InstallStatus::unregistered) {
                code = ERROR_BAD_CONFIGURATION;
                reason = L"Windows Installer не подтвердил путь к FLURUX. Запустите установленную копию через «Пуск» или выберите «Восстановить» в установщике.";
            } else if (status == flurux::InstallStatus::unsafe_component) {
                code = ERROR_INVALID_SECURITY_DESCR;
                reason = L"Не удалось подтвердить защиту файлов FLURUX. Закройте приложение и нажмите «Восстановить» в установщике.";
            }
            // The maintenance caller already reports errors in the Zapret panel.
            trace.note(Step::Trust,Kind::Windows,code);
            if (!package || interactive) MessageBoxW(nullptr, reason, package ? L"FLURUX · Компоненты" : L"FLURUX · Системный VPN", MB_ICONERROR);
            return code;
        }
        trace.note(Step::Trust,Kind::Check);
    }
    if (vpn && !elevated) {
        trace.note(Step::Elevation);
        SHELLEXECUTEINFOW request{sizeof(request)};
        request.fMask=SEE_MASK_NOASYNC;
        request.lpVerb=L"runas"; request.lpFile=module; request.lpParameters=L"/system";
        request.lpDirectory=root.c_str(); request.nShow=SW_SHOWNORMAL;
        if (ShellExecuteExW(&request)) return 0;
        DWORD error=GetLastError();
        trace.note(Step::Elevation,Kind::Windows,error);
        if (error!=ERROR_CANCELLED)
            MessageBoxW(nullptr,L"Windows не удалось открыть окно системного VPN.",L"FLURUX",MB_ICONERROR);
        return error;
    }
    std::wstring operation = tab;
#ifdef FLURUX_COMPONENTS
    if (interactive) {
        const auto status = choose_package(operation);
        if (status != ERROR_SUCCESS) {
            if (status != ERROR_CANCELLED) MessageBoxW(nullptr, L"Не удалось открыть выбор пакета. Файлы не изменены.", L"FLURUX · Компоненты", MB_ICONERROR);
            return status;
        }
    }
#endif
    // Only the ordinary desktop uses WPF. Elevated helpers keep the narrow existing entry points.
    const bool dashboard = requestType == Request::desktop && !privileged;
    const auto python = dashboard ? root / L"FLURUX.Desktop.exe" : runtime / L"pythonw.exe";
    const auto entry = root / L"run.pyw";
    SetEnvironmentVariableW(L"TCL_LIBRARY", (runtime / L"tcl/tcl8.6").c_str());
    SetEnvironmentVariableW(L"TK_LIBRARY", (runtime / L"tcl/tk8.6").c_str());
    SetEnvironmentVariableW(L"TCLLIBPATH", nullptr);
    std::wstring args = L"\"" + python.wstring() + L"\" -I -B \"" + entry.wstring() + L"\"";
    if (dashboard) args = L"\"" + python.wstring() + L"\"";
    if(package) args+=L" --flowseal "+operation;
    else if(requestType==Request::desktop && tab==L"software"){
        if(dashboard) args+=L" --software";
    } else if(!tab.empty())args+=L" --tab "+tab;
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
    trace.note(Step::Create);
#ifndef FLURUX_COMPONENTS
    flurux::consent::Session session;
    bool listening = false;
    SetEnvironmentVariableW(flurux::consent::variable, nullptr);
#endif
    if (ordinary) {
        flurux::OwnedHandle token;
        bool synthetic = false;
        error = flurux::ordinary_token(token, &synthetic);
#ifndef FLURUX_COMPONENTS
        if (!error && synthetic && !flurux::helper_rights()) listening = session.open();
#endif
        if (!error) error = flurux::start_ordinary(token.value,python.c_str(),args,root.c_str(),child);
    } else if (!CreateProcessW(python.c_str(), args.data(), nullptr, nullptr, FALSE,
                               package ? CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW : 0, package ? environment.data() : nullptr, root.c_str(), &startup, &child)) {
        error=GetLastError();
    }
    if (error) {
        trace.note(Step::Create,Kind::Windows,error);
        if (package && !interactive) return 0x20000 | (error & 0xffff);
        std::wstring message = ordinary ? L"Windows не удалось открыть обычное окно этой учётной записи."
                                       : L"Не удалось запустить FLURUX. Проверьте установку.";
        message += L" Код Windows: " + std::to_wstring(error);
        MessageBoxW(nullptr,message.c_str(),L"FLURUX",MB_ICONERROR);
        return error;
    }
    trace.note(Step::Create,Kind::Windows);
    CloseHandle(child.hThread);
#ifndef FLURUX_COMPONENTS
    if (listening) {
        SetEnvironmentVariableW(flurux::consent::variable, nullptr);
        session.serve(child.hProcess, [&](DWORD pid, const flurux::consent::Request& request) {
            return approved_helper(session, child, root, pid, request);
        });
    }
#endif
    if(privileged){
        // Keep the directory pinned for later imports as well as interpreter startup.
        if(WaitForSingleObject(child.hProcess,INFINITE)!=WAIT_OBJECT_0 ||
           !GetExitCodeProcess(child.hProcess,&error)) {
            error=GetLastError();
            trace.note(Step::ChildExit,Kind::Windows,error);
        } else trace.note(Step::ChildExit,Kind::Exit,error);
    }
    CloseHandle(child.hProcess);
    if (interactive) {
        std::wstring result = error == ERROR_SUCCESS ? (operation == L"flow-prepare"
                ? L"Основной пакет Zapret 2.0.0 установлен. Вернитесь в FLURUX и проверьте файлы."
                : L"База Zapret-FLURUX 2.0.0 установлена. Вернитесь в FLURUX и проверьте файлы.")
            : error == ERROR_PRODUCT_VERSION ? L"Установлена более новая версия. Замена на 2.0.0 отменена."
            : error == ERROR_SHARING_VIOLATION ? L"Остановите Zapret и повторите установку."
            : error == ERROR_CRC ? L"Проверка архива или файлов не пройдена."
            : L"Не удалось подготовить базу 2.0.0. Проверьте подключение и установку FLURUX. Код " + std::to_wstring(error);
        MessageBoxW(nullptr,result.c_str(),L"FLURUX · Компоненты",error ? MB_ICONERROR : MB_ICONINFORMATION);
    }
    return error;
}
