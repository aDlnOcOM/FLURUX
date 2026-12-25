#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <filesystem>
#include <string>
#include <array>
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace fs = std::filesystem;
static const wchar_t* product=L"{670D8AC3-5471-5723-97EF-D5CF18A9614E}";
#include "setup_ui.h"
#include "setup_inventory.h"
#include "maintenance.h"
#include "diagnostic_report.h"

struct File {
    HANDLE value=INVALID_HANDLE_VALUE;
    ~File(){if(value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
struct Package {
    const BYTE* bytes;
    DWORD length;
    Package(){
        HRSRC src=FindResourceW(nullptr,MAKEINTRESOURCEW(201),RT_RCDATA);
        HGLOBAL loaded=src?LoadResource(nullptr,src):nullptr;
        bytes=loaded?static_cast<const BYTE*>(LockResource(loaded)):nullptr;
        length=src?SizeofResource(nullptr,src):0;
        if(!bytes || !length)throw std::runtime_error("resource");
    }
    void save(const fs::path& dest) const {
        File file{CreateFileW(dest.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr)};
        DWORD written=0;
        if(file.value==INVALID_HANDLE_VALUE || !WriteFile(file.value,bytes,length,&written,nullptr))
            throw std::system_error(GetLastError(),std::system_category());
        if(written!=length) throw std::system_error(ERROR_WRITE_FAULT,std::system_category());
        if(!FlushFileBuffers(file.value))throw std::system_error(GetLastError(),std::system_category());
    }
    void verify(HANDLE file) const {
        LARGE_INTEGER actual{};
        if(!GetFileSizeEx(file,&actual) || actual.QuadPart!=length)throw std::runtime_error("size");
        std::array<BYTE,65536> buffer{};
        for(DWORD offset=0;offset<length;){
            DWORD n=0,request=std::min<DWORD>(static_cast<DWORD>(buffer.size()),length-offset);
            if(!ReadFile(file,buffer.data(),request,&n,nullptr) || n!=request ||
               std::memcmp(buffer.data(),bytes+offset,n))throw std::runtime_error("verify");
            offset+=n;
        }
    }
};
struct Staging {
    fs::path folder,msi;
    Staging(){
        GUID id{};wchar_t name[40]{},temp[32768]{};
        DWORD size=GetTempPathW(ARRAYSIZE(temp),temp);
        if(!size || size>=ARRAYSIZE(temp) || FAILED(CoCreateGuid(&id)) ||
           !StringFromGUID2(id,name,ARRAYSIZE(name)))throw std::runtime_error("staging");
        folder=fs::path(temp)/(std::wstring(L"FLURUX-")+name);
        if(!CreateDirectoryW(folder.c_str(),nullptr))throw std::system_error(GetLastError(),std::system_category());
        msi=folder/L"FLURUX-Desktop-x64.msi";
    }
    ~Staging(){DeleteFileW(msi.c_str());RemoveDirectoryW(folder.c_str());}
};
bool elevated(){
    HANDLE token=nullptr;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return true;
    TOKEN_ELEVATION status{};DWORD size=0;
    BOOL ok=GetTokenInformation(token,TokenElevation,&status,sizeof(status),&size);
    CloseHandle(token);return !ok || status.TokenIsElevated;
}
void open_app(const fs::path& folder){
    const auto app=folder/L"FLURUX.exe";
    if(elevated() || reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",app.c_str(),nullptr,app.parent_path().c_str(),SW_SHOWNORMAL))<=32){
        MessageBoxW(nullptr,L"FLURUX установлен. Откройте его через меню «Пуск».",L"FLURUX",MB_OK|MB_ICONINFORMATION);
    }
}
static void refresh_shortcuts(bool removed) {
    for (const auto* id : {&FOLDERID_CommonPrograms, &FOLDERID_PublicDesktop}) {
        const auto folder = known_folder(*id);
        const auto link = folder / L"FLURUX.lnk";
        SHChangeNotify(removed ? SHCNE_DELETE : SHCNE_UPDATEITEM, SHCNF_PATHW, link.c_str(), nullptr);
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW | SHCNF_FLUSH, folder.c_str(), nullptr);
    }
}

static bool shortcuts_ready(const fs::path& folder, bool reportOnly=false) {
    const auto expected=folder/L"FLURUX.exe";
    for (const auto* id : {&FOLDERID_CommonPrograms, &FOLDERID_PublicDesktop}) {
        Microsoft::WRL::ComPtr<IShellLinkW> link;
        Microsoft::WRL::ComPtr<IPersistFile> file;
        wchar_t path[32768]{};
        if (FAILED(CoCreateInstance(CLSID_ShellLink,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(link.GetAddressOf()))) ||
            FAILED(link.As(&file)) || FAILED(file->Load((known_folder(*id)/L"FLURUX.lnk").c_str(),STGM_READ)) ||
            FAILED(link->GetPath(path,ARRAYSIZE(path),nullptr,SLGP_RAWPATH))) return false;
        if (reportOnly && _wcsicmp(expected.c_str(),path)) return false;
        std::error_code error;
        if(!fs::equivalent(expected,fs::path(path),error) || error)return false;
    }
    return true;
}

static inventory::Result check_files(const fs::path& folder) {
    struct WaitCursor {
        HCURSOR previous = SetCursor(LoadCursorW(nullptr, IDC_WAIT));
        ~WaitCursor() { SetCursor(previous); }
    } cursor;
    return inventory::inspect(nullptr, folder, known_folder(FOLDERID_ProgramFilesX64)/ L"FLURUX");
}

static std::wstring maintenance_detail(const SetupChoice& choice) {
    if (choice.newer) return L"Для восстановления нужна сборка установленной версии или новее. "
        L"Этот установщик позволяет только удалить приложение. Личные профили сохранятся.";
    if (choice.older) return L"Обновление заменит файлы программы и оба ярлыка. Личные профили "
        L"сохранятся. Закройте FLURUX и подтвердите запрос Windows.";
    try {
        const auto result = check_files(choice.folder);
        const auto summary = result.different
            ? L"Количество недоступных или отличающихся от этой сборки файлов — " + std::to_wstring(result.different)
            : L"Все файлы совпадают с этой сборкой (" + std::to_wstring(result.checked) + L")";
        return summary + L".\nВосстановление заменит файлы программы и заново создаст оба ярлыка. "
            L"Личные профили сохранятся.";
    } catch (...) {
        return L"Не удалось проверить файлы. Повторно скачайте установщик для восстановления.";
    }
}

static bool registered() {
    wchar_t version[64]{};
    DWORD length = ARRAYSIZE(version);
    auto rc = MsiGetProductInfoExW(product, nullptr, MSIINSTALLCONTEXT_MACHINE,
                                     INSTALLPROPERTY_VERSIONSTRING, version, &length);
    if (rc == ERROR_UNKNOWN_PRODUCT) return false;
    if (rc != ERROR_SUCCESS) throw std::system_error(rc,std::system_category());
    return true;
}

static bool installed_locally() {
    INSTALLSTATE state = INSTALLSTATE_UNKNOWN;
    return MsiQueryFeatureStateExW(product, nullptr, MSIINSTALLCONTEXT_MACHINE,
        L"Application", &state) == ERROR_SUCCESS && state == INSTALLSTATE_LOCAL;
}

static bool leftovers(const fs::path& folder) {
    const auto system = known_folder(FOLDERID_ProgramFilesX64) / L"FLURUX";
    if (inventory::inspect(nullptr, folder, system, true).different) return true;
    for (const auto* id : {&FOLDERID_CommonPrograms, &FOLDERID_PublicDesktop}) {
        if (!inventory::absent(known_folder(*id) / L"FLURUX.lnk")) return true;
    }
    return false;
}

static bool matches_install(const fs::path& folder) {
    std::error_code error;
    return registered() && installed_locally() &&
        fs::equivalent(registered_folder(), folder, error) && !error &&
        !check_files(folder).different && shortcuts_ready(folder);
}

// Read-only and independent of the installed Python runtime and its configuration.
static void setup_diagnostics(HWND owner) {
    std::wstring text=L"FLURUX · Проверка без изменения установки\r\n";
    try {
        if (registered()) {
            text+=L"Регистрация MSI найдена.\r\n";
            const auto folder=registered_folder();
            {
                flurux::InstallLock lock;
                const auto status = flurux::admin_tree(folder / L"FLURUX.exe", lock);
                text+=L"Проверка установки для запуска помощника · ";
                if (status != flurux::InstallStatus::ok)
                    text+=L"Windows "+std::to_wstring(flurux::install_code(status))+L" · ";
                text+=flurux::install_message(status);
                text+=L"\r\n";
            }
            auto files=check_files(folder);
            text+=L"Сравнение с этим установщиком · файлов "+std::to_wstring(files.checked)+
                L" · отличий "+std::to_wstring(files.different)+L".\r\n";
            if(files.different)text+=L"У другой версии состав файлов может отличаться.\r\n";
            text+=shortcuts_ready(folder,true) ? L"Оба ярлыка проверены.\r\n" : L"Не удалось подтвердить оба ярлыка.\r\n";
        } else text+=L"Регистрация MSI не найдена. Наличие оставшихся файлов не проверялось.\r\n";
    } catch (const std::system_error& e) {
        text+=L"Проверка установки недоступна · код "+std::to_wstring(e.code().value())+L".\r\n";
    } catch (...) {
        text+=L"Не удалось проверить установку полностью.\r\n";
    }
    text+=diagnostic::previous();
    diagnostic::show(owner,text);
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int){
    using namespace diagnostic;
    Trace trace(slots[0]);
    try{
        int argc=0;auto args=CommandLineToArgvW(GetCommandLineW(),&argc);
        if(!args)return ERROR_INVALID_PARAMETER;
        if(argc==2 && std::wstring(args[1])==L"/diagnostics"){
            LocalFree(args);
            const HRESULT com=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
            setup_diagnostics(nullptr);
            if(SUCCEEDED(com))CoUninitialize();
            return 0;
        }
        Package package;
        if(argc==3 && std::wstring(args[1])==L"/extract"){
            fs::path output(args[2]);LocalFree(args);package.save(output);return 0;
        }
        LocalFree(args);if(argc!=1)return ERROR_INVALID_PARAMETER;
        const HRESULT com=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
        if (FAILED(com)) return ERROR_INSTALL_FAILURE;
        struct Apartment { ~Apartment(){CoUninitialize();} } apartment;
        wchar_t version[64]{}; DWORD capacity=ARRAYSIZE(version);
        UINT query=MsiGetProductInfoExW(product,nullptr,MSIINSTALLCONTEXT_MACHINE,
                                       INSTALLPROPERTY_VERSIONSTRING,version,&capacity);
        if(query!=ERROR_SUCCESS && query!=ERROR_UNKNOWN_PRODUCT) {
            setup_diagnostics(nullptr);
            return query;
        }
        const bool installed=query==ERROR_SUCCESS;
        SetupChoice choice{registered_folder(),version,false,false,{}};
        choice.diagnostics=setup_diagnostics;
        if(installed){
            constexpr std::array<unsigned,3> current{FLURUX_VERSION_PARTS};
            std::array<unsigned,3> found{};
            if(choice.version.empty()) choice.version=L"неизвестна";
            wchar_t trailing[2]{};
            choice.newer=swscanf_s(version,L"%u.%u.%u%c",&found[0],&found[1],&found[2],
                                   trailing,2u)!=3 || found>current;
            choice.older=!choice.newer && found<current;
            choice.detail=maintenance_detail(choice);
        }
        auto action=DialogBoxParamW(GetModuleHandleW(nullptr),
            MAKEINTRESOURCEW(installed?IDD_MAINTAIN:IDD_INSTALL),nullptr,setup_dialog,
            reinterpret_cast<LPARAM>(&choice));
        if(action==-1)throw std::runtime_error("dialog");
        if(action!=IDOK && action!=IDC_REMOVE)return ERROR_INSTALL_USEREXIT;
        const bool remove=action==IDC_REMOVE;
        trace.action(remove ? (installed ? Action::Remove : Action::Cleanup) :
            !installed ? Action::Install : choice.older ? Action::Update : Action::Repair);
        trace.note(Step::Prepare);
        MsiSetInternalUI(INSTALLUILEVEL_BASIC,nullptr);
        if (remove && !installed && !cleanup_available(choice.folder)) {
            MessageBoxW(nullptr, L"В этой папке не найдено остатков установки FLURUX. "
                L"Проверьте путь к прежней версии.", L"FLURUX", MB_OK | MB_ICONINFORMATION);
            return trace.result(Step::Result,Kind::Check,ERROR_UNKNOWN_PRODUCT);
        }
        trace.note(Step::Prepare,Kind::Check);
        trace.note(Step::Payload);
        Staging temp;
        // Pin the staging directory as well as the payload while MSI opens its source by name.
        File directory{CreateFileW(temp.folder.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,
                                   nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        BY_HANDLE_FILE_INFORMATION info{};
        if(directory.value==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(directory.value,&info))
            throw std::system_error(GetLastError(),std::system_category());
        if(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)throw std::runtime_error("directory");
        package.save(temp.msi);
        // Keep the verified filename locked for reading through Windows Installer.
        File lock{CreateFileW(temp.msi.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(lock.value==INVALID_HANDLE_VALUE)throw std::system_error(GetLastError(),std::system_category());
        package.verify(lock.value);
        trace.note(Step::Payload,Kind::Check);
        const maintenance::Request request{product, temp.msi, choice.folder, installed,
                                           remove, !choice.newer};
        auto present = [&]() { return leftovers(choice.folder); };
        auto verified = [&]() { return matches_install(choice.folder); };
        auto rc = maintenance::apply(request, registered, present, verified,trace);
        const auto restored=maintenance::check_rollback(trace,request,version,MSIINSTALLCONTEXT_MACHINE);
        if (rc == ERROR_SUCCESS) {
            trace.note(Step::Shortcuts);
            refresh_shortcuts(remove);
            trace.note(Step::Shortcuts,Kind::Check);
            trace.note(Step::FinalCheck);
            if (remove ? (registered() || present()) : !verified()) rc = ERROR_INVALID_DATA;
            trace.note(Step::FinalCheck,Kind::Check,rc);
        }
        trace.note(Step::Result,Kind::Internal,rc);
        if (rc == ERROR_SUCCESS) {
            if (remove) MessageBoxW(nullptr,
                L"FLURUX и ярлыки удалены. Настройки, профили и отдельно загруженные движки сохранены.",
                L"FLURUX", MB_OK | MB_ICONINFORMATION);
            else open_app(choice.folder);
        } else if (restored!=ERROR_SUCCESS) {
            diagnostic::show(nullptr,L"Windows не подтвердила состояние установки после отката.\r\n\r\n"+
                describe(trace.data,sizeof(trace.data),static_cast<DWORD>(std::time(nullptr))));
        } else if (rc == ERROR_SUCCESS_REBOOT_REQUIRED || rc == ERROR_INSTALL_SUSPEND) {
            MessageBoxW(nullptr,L"Перезагрузите Windows и повторно откройте установщик для проверки.",
                        L"FLURUX",MB_OK | MB_ICONINFORMATION);
        } else if (rc != ERROR_INSTALL_USEREXIT) {
            auto msg = installer_error(rc, choice.older, remove);
            if (rc == ERROR_INVALID_DATA || rc == ERROR_BAD_CONFIGURATION)
                msg = L"Windows не подтвердила состав файлов, ярлыки или регистрацию FLURUX. "
                    L"Закройте приложение и запустите этот установщик повторно. "
                    L"Если Windows потеряла запись, укажите прежнюю папку программы.";
            diagnostic::show(nullptr,msg+L"\r\n\r\n"+describe(trace.data,sizeof(trace.data),static_cast<DWORD>(std::time(nullptr))));
        }
        return rc;
    }catch(const std::system_error& error){
        if (trace.data.action) trace.note(Step::Result,Kind::Windows,static_cast<DWORD>(error.code().value()));
    }catch(...){
        if (trace.data.action) trace.note(Step::Result,Kind::Internal,ERROR_INSTALL_FAILURE);
    }
    if (trace.data.action)
        diagnostic::show(nullptr,L"Операция прервана.\r\n"+describe(trace.data,sizeof(trace.data),static_cast<DWORD>(std::time(nullptr))));
    else
        MessageBoxW(nullptr,L"Не удалось подготовить установщик. Для проверки запустите его с параметром /diagnostics.",L"FLURUX",MB_ICONERROR);
    return ERROR_INSTALL_FAILURE;
}
