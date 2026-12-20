// Pass a locally built installer. This test only opens /diagnostics, never an installation action.
// cl /std:c++17 /utf-8 /EHsc /W4 /DUNICODE /D_UNICODE setup_report.cpp user32.lib
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <filesystem>
#include <string>
#include "../../packaging/setup_ids.h"

static BOOL CALLBACK find_report(HWND window,LPARAM param) {
    if (!GetDlgItem(window,IDC_REPORT) || !GetDlgItem(window,IDC_COPY_REPORT)) return TRUE;
    *reinterpret_cast<HWND*>(param)=window;
    return FALSE;
}

int wmain(int argc,wchar_t** argv) {
    if (argc!=2 && !(argc==3 && !wcscmp(argv[2],L"--events"))) return 1;
    auto exe=std::filesystem::absolute(argv[1]);
    std::wstring args=L"\""+exe.native()+L"\" /diagnostics";
    STARTUPINFOW start{};
    start.cb=sizeof(start);
    start.dwFlags=STARTF_USESHOWWINDOW;
    start.wShowWindow=SW_HIDE;
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(exe.c_str(),args.data(),nullptr,nullptr,FALSE,0,
        nullptr,nullptr,&start,&child)) return 2;
    CloseHandle(child.hThread);
    HWND report=nullptr;
    const auto end=GetTickCount64()+30000;
    while (!report && GetTickCount64()<end && WaitForSingleObject(child.hProcess,50)==WAIT_TIMEOUT)
        EnumThreadWindows(child.dwThreadId,find_report,reinterpret_cast<LPARAM>(&report));
    if (!report) {
        PostThreadMessageW(child.dwThreadId,WM_QUIT,0,0);
        CloseHandle(child.hProcess);
        return 3;
    }
    wchar_t text[32768]{};
    DWORD_PTR count=0;
    auto ok=SendMessageTimeoutW(GetDlgItem(report,IDC_REPORT),WM_GETTEXT,ARRAYSIZE(text),
        reinterpret_cast<LPARAM>(text),SMTO_ABORTIFHUNG,5000,&count);
    bool checked=true;
    if (argc==3 && ok && count) {
        checked=false;
        const std::wstring original=text;
        PostMessageW(report,WM_COMMAND,IDC_MSI_LOG,0);
        const auto deadline=GetTickCount64()+12000;
        do {
            Sleep(100);
            ok=SendMessageTimeoutW(GetDlgItem(report,IDC_REPORT),WM_GETTEXT,ARRAYSIZE(text),
                reinterpret_cast<LPARAM>(text),SMTO_ABORTIFHUNG,5000,&count);
            if (!ok) break;
            if (wcsstr(text,L"Windows Installer · FLURUX") && !wcsstr(text,L"Чтение журнала")) {
                checked=wcsstr(text,original.c_str()) && (wcsstr(text,L"совпадений не найдено") ||
                    wcsstr(text,L"код MSI") || wcsstr(text,L"Нет прав"));
                if (wcsstr(text,L"Нет прав")) std::puts("Application log access denied.");
                else if (checked) std::puts("MSI event query completed.");
                break;
            }
        } while (GetTickCount64()<deadline);
    }
    PostMessageW(report,WM_CLOSE,0,0);
    DWORD code=1;
    bool exited=WaitForSingleObject(child.hProcess,5000)==WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.hProcess,&code) && !code;
    CloseHandle(child.hProcess);
    if (!ok || !count || !exited) return 4;
    if (!checked) return 6;
    if (!wcsstr(text,L"Проверка без изменения установки") ||
        !wcsstr(text,L"Регистрация MSI") || wcsstr(text,L":\\") || wcsstr(text,L"@")) return 5;
    std::puts("Read-only Setup /diagnostics report opened and closed successfully.");
    return 0;
}
