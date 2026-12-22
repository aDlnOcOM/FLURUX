// cl /std:c++17 /utf-8 /EHsc /W4 /DUNICODE /D_UNICODE setup_dialog.cpp user32.lib shell32.lib msi.lib ole32.lib uuid.lib gdi32.lib bcrypt.lib
// Read-only. Optional extra arguments: intact 0.8.1, intact 0.8.2 and mixed-version folders.
#define WIN32_LEAN_AND_MEAN
#define FLURUX_MAX_FOLDER 140
#include <windows.h>
#include <shlobj.h>
#include <msi.h>
#include <filesystem>
#include <string>
#include <algorithm>
#include <cstdio>
#include <stdexcept>

namespace fs = std::filesystem;
static const wchar_t* product = L"{00000000-0000-0000-0000-000000000000}";
#include "../../packaging/setup_ui.h"
#include "../../packaging/diagnostic_report.h"

static bool fits(HWND label) {
    wchar_t text[1024]{};
    if (!GetWindowTextW(label, text, ARRAYSIZE(text))) return false;
    RECT bounds{};
    GetClientRect(label, &bounds);
    RECT need = bounds;
    auto dc = GetDC(label);
    auto old = SelectObject(dc, reinterpret_cast<HFONT>(SendMessageW(label, WM_GETFONT, 0, 0)));
    DrawTextW(dc, text, -1, &need, DT_CALCRECT | DT_WORDBREAK);
    SelectObject(dc, old);
    ReleaseDC(label, dc);
    return need.bottom <= bounds.bottom && need.right <= bounds.right;
}

static bool cleanup_state(HWND window, SetupChoice& choice, const fs::path& path, bool expected) {
    SetDlgItemTextW(window, IDC_FOLDER, path.c_str());
    const auto remove = GetDlgItem(window, IDC_REMOVE);
    auto visible = [&] { return (GetWindowLongW(remove, GWL_STYLE) & WS_VISIBLE) != 0; };
    if (visible() || IsWindowEnabled(remove)) return false;
    for (int i=0; i<500; ++i) {
        SendMessageW(window, WM_TIMER, cleanupTimer, 0);
        if (!choice.changed && !choice.scan.valid()) {
            if (visible() != expected || !!IsWindowEnabled(remove) != expected) return false;
            if (!expected) SendMessageW(window, WM_COMMAND, IDC_REMOVE, 0);
            return IsWindow(window) && IsWindowEnabled(GetDlgItem(window,IDOK));
        }
        Sleep(10);
    }
    return false;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 2 && argc != 3 && argc != 5) return 1;
    const auto file = fs::absolute(argv[1]);
    auto exe = LoadLibraryExW(file.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!exe) return 2;
    const auto target = file.parent_path() / L"Пример папки FLURUX";
    std::wstring hint;
    if (argc == 5) {
        for (int index = 2; index <= 4; ++index) {
            const auto folder = fs::absolute(argv[index]);
            const bool intact = index != 4;
            if (!fs::is_regular_file(folder / L"run.pyw") ||
                !fs::is_regular_file(folder / L"FLURUX.exe")) return 21;
            if (known_flurux_desktop(folder) != intact || valid_folder(folder, hint) ||
                valid_folder(folder, hint, true) != intact) return 22;
        }
    }
    const auto quoted = entered_folder(L"\"" + target.native() + L"\\\"");
    if (quoted != target || !valid_folder(quoted, hint) || !hint.empty()) return 3;
    for (const auto& text : {file.native(), file.parent_path().native(), L"\"" + target.native(),
            target.native() + L"\"", L"\"\"" + target.native() + L"\"\"", std::wstring(L"relative"),
            std::wstring(L"\"C:\\CON\""), L"C:\\" + std::wstring(146, L'A')}) {
        if (valid_folder(entered_folder(text), hint) || hint.empty()) return 4;
    }
    for (UINT rc : {1603u, 1618u, 1612u, 1625u, 112u, 9999u}) {
        const auto update = installer_error(rc, true, false);
        if (update.find(std::to_wstring(rc)) == std::wstring::npos) return 5;
        if (rc == 1603 && update.find(L"Обновить и восстановить") == std::wstring::npos) return 6;
        if (installer_error(rc, false, true).find(L"Обновить и восстановить") != std::wstring::npos) return 7;
    }
    for (int mode = 0; mode < 4; ++mode) {
        SetupChoice choice{target, mode ? L"0.8.0" : L"", mode == 2, mode == 3,
            L"Количество недоступных или отличающихся от этой сборки файлов — 1059.\n"
            L"Восстановление заменит файлы программы и заново создаст оба ярлыка. Личные профили сохранятся."};
        HWND dlg = CreateDialogParamW(exe, MAKEINTRESOURCEW(mode ? IDD_MAINTAIN : IDD_INSTALL),
            nullptr, setup_dialog, reinterpret_cast<LPARAM>(&choice));
        if (!dlg || IsWindowEnabled(GetDlgItem(dlg, IDOK)) != (mode != 3)) return 8;
        if (!GetDlgItem(dlg, IDC_REMOVE) || !GetDlgItem(dlg, IDC_DIAGNOSTICS)) return 13;
        bool invoked = false;
        choice.diagnostics = [](HWND owner){ SetPropW(owner,L"Checked",GetModuleHandleW(nullptr)); };
        SendMessageW(dlg,WM_COMMAND,IDC_DIAGNOSTICS,0);
        invoked = RemovePropW(dlg,L"Checked") != nullptr;
        if (!invoked || !IsWindow(dlg)) return 14;
        wchar_t text[512]{};
        GetDlgItemTextW(dlg, IDOK, text, ARRAYSIZE(text));
        if (std::wstring(text) != (mode == 0 ? L"&Установить" :
                mode == 2 ? L"&Обновить и восстановить" : L"&Восстановить")) return 9;
        if (mode) {
            if (!IsWindowEnabled(GetDlgItem(dlg,IDC_REMOVE)) ||
                !(GetWindowLongW(GetDlgItem(dlg,IDC_REMOVE),GWL_STYLE) & WS_VISIBLE)) return 23;
            if (!fits(GetDlgItem(dlg, IDC_DETAIL))) return 10;
        } else {
            if (!cleanup_state(dlg, choice, target, false)) return 24;
            if (argc == 3) {
                const auto fixture = fs::absolute(argv[2]);
                if (!cleanup_state(dlg, choice, fixture / L"empty", false)) return 25;
                if (!cleanup_state(dlg, choice, fixture / L"foreign", false)) return 26;
                if (!cleanup_state(dlg, choice, fixture / L"intact", true)) return 27;
                if (!cleanup_state(dlg, choice, fixture / L"mixed", false)) return 28;
                SetDlgItemTextW(dlg, IDC_FOLDER, (fixture / L"intact").c_str());
                SendMessageW(dlg, WM_TIMER, cleanupTimer, 0);
                if (!cleanup_state(dlg, choice, target, false)) return 29;
            }
            for (auto item = GetWindow(dlg, GW_CHILD); item; item = GetWindow(item, GW_HWNDNEXT)) {
                GetClassNameW(item, text, ARRAYSIZE(text));
                if (!_wcsicmp(text, L"Static") && !fits(item)) return 11;
            }
            SetDlgItemTextW(dlg, IDC_FOLDER, L"changed");
            SendMessageW(dlg, WM_COMMAND, IDC_DEFAULT_FOLDER, 0);
        }
        GetDlgItemTextW(dlg, IDC_FOLDER, text, ARRAYSIZE(text));
        if (target != text) return 12;
        DestroyWindow(dlg);
    }
    constexpr wchar_t sample[]=L"FLURUX · Диагностика";
    diagnostic::Report state(sample);
    state.read=[](){return std::wstring(L"Test result");};
    auto dialog=CreateDialogParamW(exe,MAKEINTRESOURCEW(IDD_DIAGNOSTICS),nullptr,
        diagnostic::dialog,reinterpret_cast<LPARAM>(&state));
    if (!dialog || !GetDlgItem(dialog,IDC_COPY_REPORT) || !GetDlgItem(dialog,IDOK) ||
        !GetDlgItem(dialog,IDC_MSI_LOG) || state.pending.valid()) return 15;
    auto report=GetDlgItem(dialog,IDC_REPORT);
    wchar_t result[128]{};
    if (!report || !(GetWindowLongPtrW(report,GWL_STYLE)&ES_READONLY) ||
        !GetWindowTextW(report,result,ARRAYSIZE(result)) || wcscmp(result,sample)) return 16;
    if (!fits(GetDlgItem(dialog,IDC_COPY_REPORT)) || !fits(GetDlgItem(dialog,IDOK))) return 17;
    if (!fits(GetDlgItem(dialog,IDC_MSI_LOG))) return 18;
    SendMessageW(dialog,WM_COMMAND,IDC_MSI_LOG,0);
    if (!state.pending.valid() ||
        state.pending.wait_for(std::chrono::seconds(5))!=std::future_status::ready) return 19;
    SendMessageW(dialog,WM_TIMER,1,0);
    wchar_t updated[1024]{};
    if (!GetWindowTextW(report,updated,ARRAYSIZE(updated)) || !wcsstr(updated,L"Test result") ||
        !wcsstr(updated,sample) || !IsWindowEnabled(GetDlgItem(dialog,IDC_MSI_LOG))) return 20;
    DestroyWindow(dialog);
    FreeLibrary(exe);
    std::puts("Setup: paths, error hints, 4 dialog states and text bounds OK.");
    return 0;
}
