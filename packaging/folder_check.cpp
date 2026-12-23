#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msiquery.h>
#include <shlobj.h>
#include <algorithm>
#include <filesystem>
#include <string>
#include <stdexcept>

namespace fs = std::filesystem;
#include "install_folder.h"

// Validate in the MSI execute sequence as well as in the bootstrapper, before
// Windows Installer can create the application directory or change its ACL.
extern "C" __declspec(dllexport) UINT __stdcall CheckInstallFolder(MSIHANDLE session) {
    std::wstring hint;
    try {
        wchar_t buffer[32768]{};
        DWORD length=ARRAYSIZE(buffer);
        if(MsiGetTargetPathW(session,L"INSTALLDIR",buffer,&length)==ERROR_SUCCESS){
            fs::path folder(buffer);
            if(folder.has_relative_path() && folder.filename().empty()) folder=folder.parent_path();
            wchar_t repair[2]{};
            DWORD n=ARRAYSIZE(repair);
            const bool recover=MsiGetPropertyW(session,L"FLURUXRECOVER",repair,&n)==ERROR_SUCCESS &&
                               n==1 && repair[0]==L'1';
            if (valid_folder(folder, hint, recover)) return ERROR_SUCCESS;
        }
    } catch (...) {}
    PMSIHANDLE message=MsiCreateRecord(0);
    MsiRecordSetStringW(message,0,hint.empty() ?
        L"Выберите новую или пустую папку FLURUX на локальном диске без ссылок." : hint.c_str());
    MsiProcessMessage(session,INSTALLMESSAGE_ERROR,message);
    return ERROR_INSTALL_FAILURE;
}
