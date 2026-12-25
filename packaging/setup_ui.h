#pragma once
#include <shobjidl.h>
#include <future>
#include <wrl/client.h>
#include "setup_ids.h"
#include "admin_location.h"

struct SetupChoice {
    fs::path folder;
    std::wstring version;
    bool older = false;
    bool newer = false;
    std::wstring detail;
    void (*diagnostics)(HWND) = nullptr;
    std::future<bool> scan;
    fs::path checking;
    bool changed = false;
};

#include "install_folder.h"

// Explorer's "Copy as path" encloses the complete path in a single pair of quotes.
// Keep every character inside the quotes for the normal folder checks.
static fs::path entered_folder(std::wstring value) {
    if (value.size() >= 2 && value.front() == L'"' && value.back() == L'"')
        value = value.substr(1, value.size() - 2);
    fs::path folder(value);
    if (folder.has_relative_path() && folder.filename().empty()) folder = folder.parent_path();
    return folder;
}

static std::wstring installer_error(UINT rc, bool update, bool remove) {
    std::wstring text = remove ? L"Не удалось удалить FLURUX." :
        update ? L"Не удалось обновить FLURUX." : L"Windows не завершила установку FLURUX.";
    text += L"\nКод Windows Installer — " + std::to_wstring(rc) + L".\n\n";
    switch (rc) {
    case ERROR_INSTALL_ALREADY_RUNNING:
        return text + L"Дождитесь завершения другой установки или обновления Windows и повторите попытку.";
    case ERROR_DISK_FULL:
        return text + L"Освободите место на системном диске и на диске установки, затем повторите попытку.";
    case ERROR_INSTALL_SOURCE_ABSENT:
        return text + L"Windows не нашла исходный пакет. Откройте EXE-установщик той же версии и выберите «Восстановить».";
    case ERROR_INSTALL_PACKAGE_REJECTED:
        return text + L"Действие ограничено правилами Windows. Обратитесь к администратору компьютера.";
    case ERROR_INSTALL_FAILURE:
        if (update && !remove)
            return text + L"Закройте FLURUX. Запустите EXE вручную, выберите «Обновить и восстановить» "
                L"и подтвердите запрос Windows, если он появится. Удалять старую версию заранее не нужно.";
        break;
    }
    return text + L"Закройте FLURUX и повторите попытку. Если ошибка повторяется, сохраните код для обращения за помощью.";
}

static fs::path registered_folder() {
    wchar_t text[32768]{};
    DWORD length = ARRAYSIZE(text);
    const auto state = MsiGetComponentPathExW(product, L"{33120448-451B-5A7A-8A5E-E610FEAC65FD}",
        nullptr, MSIINSTALLCONTEXT_MACHINE, text, &length);
    if (state == INSTALLSTATE_LOCAL && text[0]) return fs::path(text).parent_path();
    length = ARRAYSIZE(text);
    if (MsiGetProductInfoExW(product, nullptr, MSIINSTALLCONTEXT_MACHINE,
        INSTALLPROPERTY_INSTALLLOCATION, text, &length) == ERROR_SUCCESS && text[0]) {
        fs::path folder(text);
        if (folder.has_relative_path() && !folder.has_filename()) folder = folder.parent_path();
        return folder;
    }
    return known_folder(FOLDERID_ProgramFilesX64) / L"FLURUX";  // Versions without InstallLocation.
}

static void browse(HWND owner) {
    Microsoft::WRL::ComPtr<IFileOpenDialog> dialog;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(dialog.GetAddressOf())))) return;
    DWORD flags{};
    dialog->GetOptions(&flags);
    dialog->SetOptions(flags | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dialog->SetTitle(L"Выберите родительскую папку для FLURUX");
    if (FAILED(dialog->Show(owner))) return;
    Microsoft::WRL::ComPtr<IShellItem> selected;
    PWSTR raw = nullptr;
    if (SUCCEEDED(dialog->GetResult(selected.GetAddressOf())) &&
        SUCCEEDED(selected->GetDisplayName(SIGDN_FILESYSPATH, &raw))) {
        fs::path path(raw);
        CoTaskMemFree(raw);
        if (_wcsicmp(path.filename().c_str(), L"FLURUX") != 0) path /= L"FLURUX";
        SetDlgItemTextW(owner, IDC_FOLDER, path.c_str());
    }
}

constexpr UINT_PTR cleanupTimer = 56;

static fs::path dialog_folder(HWND window) {
    wchar_t text[32768]{};
    GetDlgItemTextW(window, IDC_FOLDER, text, ARRAYSIZE(text));
    return entered_folder(text);
}

static void cleanup_button(HWND window, bool enabled) {
    const HWND button = GetDlgItem(window, IDC_REMOVE);
    EnableWindow(button, enabled);
    ShowWindow(button, enabled ? SW_SHOWNA : SW_HIDE);
}

static void schedule_cleanup_check(HWND window, SetupChoice& choice) {
    cleanup_button(window, false);
    choice.changed = true;
    SetTimer(window, cleanupTimer, 250, nullptr);
}

// One worker at a time. Discard the result if the path changed while reading.
static void update_cleanup(HWND window, SetupChoice& choice) {
    if (choice.scan.valid()) {
        if (choice.scan.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
            return;
        const bool found = choice.scan.get();
        if (!choice.changed && choice.checking == dialog_folder(window)) {
            KillTimer(window, cleanupTimer);
            cleanup_button(window, found);
            return;
        }
    }
    choice.changed = false;
    choice.checking = dialog_folder(window);
    try {
        choice.scan = std::async(std::launch::async, cleanup_available, choice.checking);
        SetTimer(window, cleanupTimer, 70, nullptr);
    } catch (...) {
        KillTimer(window, cleanupTimer);
        cleanup_button(window, false);
    }
}

static INT_PTR CALLBACK setup_dialog(HWND window, UINT msg, WPARAM wparam, LPARAM lparam) {
    auto choice = reinterpret_cast<SetupChoice*>(GetWindowLongPtrW(window, DWLP_USER));
    try {
        if (msg == WM_INITDIALOG) {
            choice = reinterpret_cast<SetupChoice*>(lparam);
            SetWindowLongPtrW(window, DWLP_USER, lparam);
            SetDlgItemTextW(window, IDC_FOLDER, choice->folder.c_str());
            if (!choice->version.empty()) {
                SetDlgItemTextW(window, IDC_VERSION, (L"Установлена версия " + choice->version).c_str());
                SetDlgItemTextW(window, IDC_DETAIL, choice->detail.c_str());
                if (choice->older) SetDlgItemTextW(window, IDOK, L"&Обновить и восстановить");
                if (choice->newer) EnableWindow(GetDlgItem(window, IDOK), FALSE);
            } else {
                schedule_cleanup_check(window, *choice);
            }
            return TRUE;
        }
        if (choice && choice->version.empty()) {
            if (msg == WM_TIMER && wparam == cleanupTimer) {
                update_cleanup(window, *choice);
                return TRUE;
            }
            if ((msg == WM_COMMAND && LOWORD(wparam) == IDC_FOLDER && HIWORD(wparam) == EN_CHANGE) ||
                (msg == WM_ACTIVATE && LOWORD(wparam) != WA_INACTIVE))
                schedule_cleanup_check(window, *choice);
            if (msg == WM_DESTROY) KillTimer(window, cleanupTimer);
        }
        if (msg == WM_CLOSE) { EndDialog(window, IDCANCEL); return TRUE; }
        if (msg != WM_COMMAND || !choice) return FALSE;
        switch (LOWORD(wparam)) {
        case IDCANCEL: EndDialog(window, IDCANCEL); return TRUE;
        case IDC_DIAGNOSTICS:
            if (choice->diagnostics) choice->diagnostics(window);
            return TRUE;
        case IDC_BROWSE: browse(window); return TRUE;
        case IDC_DEFAULT_FOLDER:
            if (choice->version.empty()) {
                SetDlgItemTextW(window, IDC_FOLDER, choice->folder.c_str());
                SetFocus(GetDlgItem(window, IDC_FOLDER));
            }
            return TRUE;
        case IDC_REMOVE:
        case IDOK:
            if (choice->newer && LOWORD(wparam) == IDOK) return TRUE;
            if (choice->version.empty()) {
                const auto folder = dialog_folder(window);
                if (LOWORD(wparam) == IDC_REMOVE &&
                    (!IsWindowEnabled(GetDlgItem(window, IDC_REMOVE)) ||
                     folder != choice->checking || !cleanup_available(folder))) {
                    schedule_cleanup_check(window, *choice);
                    return TRUE;
                }
                std::wstring hint;
                if (!valid_folder(folder, hint, true)) {
                    MessageBoxW(window, hint.c_str(),
                        L"Папка установки", MB_OK | MB_ICONINFORMATION);
                    SetFocus(GetDlgItem(window, IDC_FOLDER));
                    SendDlgItemMessageW(window, IDC_FOLDER, EM_SETSEL, 0, -1);
                    return TRUE;
                }
                if (LOWORD(wparam) == IDOK && !flurux::InstallLock{}.existing_parents_ready(folder) &&
                    MessageBoxW(window,
                        L"Не удалось подтвердить защиту родительских папок или корня диска. "
                        L"В этой папке могут не запуститься Zapret и системный VPN.\n\n"
                        L"Продолжить установку здесь? Чтобы выбрать другую папку, нажмите «Нет».",
                        L"Проверка пути FLURUX", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) {
                    SetFocus(GetDlgItem(window, IDC_FOLDER));
                    return TRUE;
                }
                if (LOWORD(wparam) == IDOK && known_flurux_desktop(folder) &&
                    MessageBoxW(window, L"В этой папке осталась предыдущая версия FLURUX. "
                        L"Заменить файлы программы и восстановить регистрацию в Windows?",
                        L"Восстановление FLURUX", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES)
                    return TRUE;
                choice->folder = folder;
            }
            if (LOWORD(wparam) == IDC_REMOVE) {
                const auto prompt = (choice->version.empty() ? L"Удалить остатки FLURUX и ярлыки?\n" : L"Удалить FLURUX и оба ярлыка?\n") + choice->folder.native() +
                    L"\n\nНастройки, профили и отдельно загруженные движки сохранятся. "
                    L"Если включена блокировка сети, сначала снимите её в разделе «Каскады».";
                if (MessageBoxW(window, prompt.c_str(), L"Удаление FLURUX",
                                MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return TRUE;
            }
            EndDialog(window, LOWORD(wparam));
            return TRUE;
        }
    } catch (...) {
        MessageBoxW(window, L"Не удалось открыть папку. Введите полный путь вручную.", L"FLURUX", MB_OK);
        return TRUE;
    }
    return FALSE;
}
