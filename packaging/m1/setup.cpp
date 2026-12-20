#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <msi.h>
#include <objbase.h>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <string>
#include "product.h"
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace fs = std::filesystem;
constexpr wchar_t title[] = L"FLURUX 0.9.0-dev";
struct Stage {
    fs::path folder, file;
    HANDLE lock = INVALID_HANDLE_VALUE;

    ~Stage() {
        if (lock != INVALID_HANDLE_VALUE) CloseHandle(lock);
        if (!file.empty()) DeleteFileW(file.c_str());
        if (!folder.empty()) RemoveDirectoryW(folder.c_str());
    }
    UINT save() {
        auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(201), RT_RCDATA);
        if (!resource) return ERROR_RESOURCE_DATA_NOT_FOUND;
        auto data = LockResource(LoadResource(nullptr, resource));
        DWORD length = SizeofResource(nullptr, resource);
        if (!data || !length) return ERROR_INVALID_DATA;
        GUID id{};
        wchar_t name[40]{}, temp[32768]{};
        DWORD size = GetTempPathW(ARRAYSIZE(temp),temp);
        if (!size || size >= ARRAYSIZE(temp) || FAILED(CoCreateGuid(&id)) ||
            !StringFromGUID2(id,name,ARRAYSIZE(name))) return ERROR_PATH_NOT_FOUND;
        auto target = fs::path(temp) / (std::wstring(L"FLURUX-M1-") + name);
        if (!CreateDirectoryW(target.c_str(),nullptr)) return GetLastError();
        folder = target;
        auto path = folder / L"FLURUX-M1.msi";
        auto out = CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (out == INVALID_HANDLE_VALUE) return GetLastError();
        file = path;
        DWORD written = 0;
        bool ok = WriteFile(out,data,length,&written,nullptr) && written == length;
        CloseHandle(out);
        if (!ok) return ERROR_WRITE_FAULT;
        lock = CreateFileW(file.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if (lock == INVALID_HANDLE_VALUE) return GetLastError();
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(lock,&info) || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT ||
            info.nFileSizeHigh || info.nFileSizeLow != length) return ERROR_INVALID_DATA;
        BYTE buffer[32768];
        for (DWORD offset = 0; offset < length;) {
            DWORD read = 0, count = (std::min)(DWORD(sizeof(buffer)),length - offset);
            if (!ReadFile(lock,buffer,count,&read,nullptr) || read != count ||
                memcmp(buffer,static_cast<const BYTE*>(data) + offset,read)) return ERROR_INVALID_DATA;
            offset += read;
        }
        return ERROR_SUCCESS;
    }
};

static UINT setup() {
    const auto state = MsiQueryProductStateW(product);
    if (state != INSTALLSTATE_UNKNOWN && state != INSTALLSTATE_DEFAULT) return ERROR_BAD_CONFIGURATION;
    const bool installed = state == INSTALLSTATE_DEFAULT;
    const TASKDIALOG_BUTTON choices[] = {
        {101,installed ? L"Восстановить" : L"Установить"}, {102,L"Удалить"}
    };
    TASKDIALOGCONFIG config{sizeof(config)};
    config.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    config.pszWindowTitle = title;
    config.pszMainInstruction = installed ? L"Обслуживание тестовой версии" : L"Установка тестовой версии";
    config.pszContent = L"Локальная проверка интерфейса и ядра. Доступ к сети не требуется.\n\n"
        L"Только для текущего пользователя. Версия 0.8.2 и её настройки сохранятся. "
        L"Перед продолжением закройте FLURUX 0.9.0-dev.";
    config.cButtons = installed ? 2 : 1;
    config.pButtons = choices;
    config.nDefaultButton = 101;
    int choice = IDCANCEL;
    if (FAILED(TaskDialogIndirect(&config,&choice,nullptr,nullptr))) return ERROR_INVALID_WINDOW_HANDLE;
    if (choice != 101 && !(choice == 102 && installed)) return ERROR_INSTALL_USEREXIT;
    MsiSetInternalUI(INSTALLUILEVEL_BASIC,nullptr);
    const bool remove = choice == 102;
    UINT rc;
    Stage stage;
    if (remove) {
        if (MessageBoxW(nullptr,L"Удалить только FLURUX 0.9.0-dev?",title,
                        MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2) != IDYES) return ERROR_INSTALL_USEREXIT;
        rc = MsiConfigureProductExW(product,INSTALLLEVEL_DEFAULT,INSTALLSTATE_ABSENT,
                                    L"REMOVE=ALL REBOOT=ReallySuppress");
    } else {
        rc = stage.save();
        if (!rc) rc = MsiInstallProductW(stage.file.c_str(),installed ?
            L"REINSTALL=ALL REINSTALLMODE=vamus REBOOT=ReallySuppress" : L"REBOOT=ReallySuppress");
    }
    if (rc != ERROR_SUCCESS) return rc;
    const auto expected = remove ? INSTALLSTATE_UNKNOWN : INSTALLSTATE_DEFAULT;
    if (MsiQueryProductStateW(product) != expected) return ERROR_BAD_CONFIGURATION;
    MessageBoxW(nullptr,remove ? L"Тестовая версия удалена." :
        L"Откройте «FLURUX 0.9.0-dev» в меню «Пуск».",title,MB_OK|MB_ICONINFORMATION);
    return ERROR_SUCCESS;
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int) {
    const HRESULT initialized = CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    UINT rc = ERROR_INSTALL_FAILURE;
    try { rc = setup(); } catch (...) {}
    if (rc == ERROR_SUCCESS_REBOOT_REQUIRED)
        MessageBoxW(nullptr,L"Для завершения перезагрузите Windows.",title,MB_OK|MB_ICONINFORMATION);
    else if (rc && rc != ERROR_INSTALL_USEREXIT)
        MessageBoxW(nullptr,(L"Операция не завершена. Код Windows " + std::to_wstring(rc) +
            L". Закройте тестовую версию и проверьте состояние установки.").c_str(),title,MB_OK|MB_ICONERROR);
    if (SUCCEEDED(initialized)) CoUninitialize();
    return static_cast<int>(rc);
}
