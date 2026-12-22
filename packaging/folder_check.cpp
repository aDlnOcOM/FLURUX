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
            bool known = false;
            if (valid_folder(folder, hint, recover, &known)) {
#ifdef FLURUX_PREVIOUS_STANDALONE
                if (known) {
                    inventory::Algorithm alg;
                    if (BCryptOpenAlgorithmProvider(&alg.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
                        return ERROR_INSTALL_FAILURE;
                    // Only the confirmed previous package owns these retired files.
                    // Private properties keep their destinations out of the command line.
                    if (previous_standalone(folder, alg.value)) {
                        const auto archive = folder / L"Offline";
                        const auto notes = folder / L"releases";
                        if (inventory::matches(archive / L"tor-expert.tar.gz", alg.value, oldArchiveSize, oldArchiveDigest) &&
                            MsiSetPropertyW(session, L"FluruxOldArchive", archive.c_str()) != ERROR_SUCCESS)
                            return ERROR_INSTALL_FAILURE;
                        if (inventory::matches(notes / L"v0.9.6-dev.md", alg.value, oldNotesSize, oldNotesDigest) &&
                            MsiSetPropertyW(session, L"FluruxOldNotes", notes.c_str()) != ERROR_SUCCESS)
                            return ERROR_INSTALL_FAILURE;
                    }
                }
#endif
                return ERROR_SUCCESS;
            }
        }
    } catch (...) {}
    PMSIHANDLE message=MsiCreateRecord(0);
    MsiRecordSetStringW(message,0,hint.empty() ?
        L"Выберите новую или пустую папку FLURUX на локальном диске без ссылок." : hint.c_str());
    MsiProcessMessage(session,INSTALLMESSAGE_ERROR,message);
    return ERROR_INSTALL_FAILURE;
}
