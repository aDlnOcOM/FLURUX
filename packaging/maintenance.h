#pragma once
#include <windows.h>
#include <msi.h>
#include <filesystem>
#include <string>

// Keep both packages in a single Windows Installer transaction. In particular,
// do not commit the old package's removal until the new files have been read back.
namespace maintenance {
struct Transaction {
    MSIHANDLE id = 0;
    HANDLE changed = nullptr;
    bool active = false;
    Transaction() = default;
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    UINT begin() {
        UINT rc = MsiBeginTransactionW(L"FLURUX", 0, &id, &changed);
        active = rc == ERROR_SUCCESS;
        return rc;
    }
    UINT finish(bool commit) {
        const UINT rc = MsiEndTransaction(commit ? MSITRANSACTIONSTATE_COMMIT : MSITRANSACTIONSTATE_ROLLBACK);
        if (!commit || rc == ERROR_SUCCESS || rc == ERROR_SUCCESS_REBOOT_REQUIRED) active = false;
        return rc;
    }
    ~Transaction() {
        if (active) finish(false);
        if (changed) CloseHandle(changed);
        if (id) MsiCloseHandle(id);
    }
};

struct Request {
    const wchar_t* code;
    std::filesystem::path msi;
    std::filesystem::path folder;
    bool installed;
    bool remove;
    bool allowSource;
};

inline UINT unregister_product(const Request& request) {
    auto rc = MsiConfigureProductExW(request.code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT,
                                     L"REMOVE=ALL REBOOT=ReallySuppress");
    if (request.allowSource && (rc == ERROR_INSTALL_SOURCE_ABSENT || rc == ERROR_BAD_CONFIGURATION))
        rc = MsiInstallProductW(request.msi.c_str(), L"REMOVE=ALL REBOOT=ReallySuppress");
    return rc;
}

template<class Registered, class Present, class Verify>
UINT apply(const Request& request, Registered registered, Present present, Verify verify) {
    if (!request.folder.is_absolute() || !request.folder.has_filename() ||
        request.folder.native().find_first_of(L"\"\r\n") != std::wstring::npos)
        return ERROR_INVALID_PARAMETER;
    Transaction transaction;
    auto rc = transaction.begin();
    if (rc != ERROR_SUCCESS) return rc;
    if (registered() != request.installed) return ERROR_BAD_CONFIGURATION;
    if (request.installed) {
        rc = unregister_product(request);
        if (rc != ERROR_SUCCESS) return rc == ERROR_SUCCESS_REBOOT_REQUIRED ? ERROR_INSTALL_SUSPEND : rc;
        if (registered()) return ERROR_BAD_CONFIGURATION;
    }
    // Some damaged products lose the MSI registration while leaving the entire
    // old feature on disk. Reclaim only the known package via the MSI validator.
    if (!request.remove || present()) {
        if (request.remove && !request.allowSource) return ERROR_BAD_CONFIGURATION;
        const auto options = L"REBOOT=ReallySuppress ADDLOCAL=Application REINSTALLMODE=amus "
            L"FLURUXRECOVER=1 INSTALLDIR=\"" + request.folder.native() + L"\"";
        rc = MsiInstallProductW(request.msi.c_str(), options.c_str());
        if (rc != ERROR_SUCCESS) return rc == ERROR_SUCCESS_REBOOT_REQUIRED ? ERROR_INSTALL_SUSPEND : rc;
        if (!registered() || !verify()) return ERROR_INVALID_DATA;
        if (request.remove) {
            rc = unregister_product(request);
            if (rc != ERROR_SUCCESS) return rc == ERROR_SUCCESS_REBOOT_REQUIRED ? ERROR_INSTALL_SUSPEND : rc;
        }
    }
    if (request.remove && (registered() || present())) return ERROR_INVALID_DATA;
    return transaction.finish(true);
}
} // namespace maintenance
