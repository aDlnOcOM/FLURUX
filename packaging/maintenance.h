#pragma once
#include <windows.h>
#include <msi.h>
#include <filesystem>
#include <string>
#include "diagnostic_trace.h"

// Keep both packages in a single Windows Installer transaction. In particular,
// do not commit the old package's removal until the new files have been read back.
namespace maintenance {
using diagnostic::Kind;
using diagnostic::Step;
using diagnostic::Trace;
struct Transaction {
    Trace& trace;
    MSIHANDLE id = 0;
    HANDLE changed = nullptr;
    bool active = false;
    explicit Transaction(Trace& log) : trace(log) {}
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    UINT begin() {
        trace.note(Step::Begin);
        UINT rc = MsiBeginTransactionW(L"FLURUX", 0, &id, &changed);
        active = rc == ERROR_SUCCESS;
        return trace.result(Step::Begin,Kind::MSI,rc);
    }
    UINT finish(bool commit) {
        const auto step=commit ? Step::Commit : Step::Rollback;
        trace.note(step);
        const UINT rc = MsiEndTransaction(commit ? MSITRANSACTIONSTATE_COMMIT : MSITRANSACTIONSTATE_ROLLBACK);
        if (!commit || rc == ERROR_SUCCESS || rc == ERROR_SUCCESS_REBOOT_REQUIRED) active = false;
        return trace.result(step,Kind::MSI,rc);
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

// The transaction result alone does not confirm that MSI restored the old registration.
// Always retain the original failure separately from this read-only consistency check.
inline UINT check_rollback(Trace& trace,const Request& request,const wchar_t* previous,
                           MSIINSTALLCONTEXT context) {
    if (!trace.data.count ||
        trace.data.entries[trace.data.count-1].step!=static_cast<DWORD>(Step::Rollback))
        return ERROR_SUCCESS;
    trace.note(Step::RollbackCheck);
    wchar_t version[64]{};
    DWORD length=ARRAYSIZE(version);
    UINT rc=MsiGetProductInfoExW(request.code,nullptr,context,INSTALLPROPERTY_VERSIONSTRING,
                                 version,&length);
    if (rc==ERROR_SUCCESS) {
        if (!request.installed || wcscmp(previous,version)) rc=ERROR_BAD_CONFIGURATION;
    } else if (rc==ERROR_UNKNOWN_PRODUCT && !request.installed) {
        rc=ERROR_SUCCESS;
    }
    return trace.result(Step::RollbackCheck,Kind::Check,rc);
}

inline UINT unregister_product(const Request& request, Trace& trace, Step step) {
    trace.note(step);
    auto rc = MsiConfigureProductExW(request.code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT,
                                     L"REMOVE=ALL REBOOT=ReallySuppress");
    trace.note(step,Kind::MSI,rc);
    if (request.allowSource && (rc == ERROR_INSTALL_SOURCE_ABSENT || rc == ERROR_BAD_CONFIGURATION)) {
        trace.note(Step::RemoveSource);
        rc = MsiInstallProductW(request.msi.c_str(), L"REMOVE=ALL REBOOT=ReallySuppress");
        trace.note(Step::RemoveSource,Kind::MSI,rc);
    }
    return rc;
}

template<class Registered, class Present, class Verify>
UINT apply(const Request& request, Registered registered, Present present, Verify verify, Trace& trace) {
    if (!request.folder.is_absolute() || !request.folder.has_filename() ||
        request.folder.native().find_first_of(L"\"\r\n") != std::wstring::npos)
        return ERROR_INVALID_PARAMETER;
    Transaction transaction(trace);
    auto rc = transaction.begin();
    if (rc != ERROR_SUCCESS) return rc;
    trace.note(Step::Registration);
    if (registered() != request.installed)
        return trace.result(Step::Registration, Kind::Check, ERROR_BAD_CONFIGURATION);
    trace.note(Step::Registration,Kind::Check);
    if (request.installed) {
        rc = unregister_product(request,trace,Step::Remove);
        if (rc != ERROR_SUCCESS) return rc == ERROR_SUCCESS_REBOOT_REQUIRED ? ERROR_INSTALL_SUSPEND : rc;
        trace.note(Step::CheckRemoved);
        if (registered()) return trace.result(Step::CheckRemoved,Kind::Check,ERROR_BAD_CONFIGURATION);
        trace.note(Step::CheckRemoved,Kind::Check);
    }
    // Some damaged products lose the MSI registration while leaving the entire
    // old feature on disk. Reclaim only the known package via the MSI validator.
    if (!request.remove || present()) {
        if (request.remove && !request.allowSource) return ERROR_BAD_CONFIGURATION;
        const auto options = L"REBOOT=ReallySuppress ADDLOCAL=Application REINSTALLMODE=amus "
            L"FLURUXRECOVER=1 INSTALLDIR=\"" + request.folder.native() + L"\"";
        trace.note(Step::Install);
        rc = MsiInstallProductW(request.msi.c_str(), options.c_str());
        trace.note(Step::Install,Kind::MSI,rc);
        if (rc != ERROR_SUCCESS) return rc == ERROR_SUCCESS_REBOOT_REQUIRED ? ERROR_INSTALL_SUSPEND : rc;
        trace.note(Step::CheckRegistration);
        if (!registered()) return trace.result(Step::CheckRegistration,Kind::Check,ERROR_INVALID_DATA);
        trace.note(Step::CheckRegistration,Kind::Check);
        trace.note(Step::Verify);
        if (!verify()) return trace.result(Step::Verify,Kind::Check,ERROR_INVALID_DATA);
        trace.note(Step::Verify,Kind::Check);
        if (request.remove) {
            rc = unregister_product(request,trace,Step::Cleanup);
            if (rc != ERROR_SUCCESS) return rc == ERROR_SUCCESS_REBOOT_REQUIRED ? ERROR_INSTALL_SUSPEND : rc;
        }
    }
    if (request.remove) {
        trace.note(Step::CheckCleanup);
        if (registered() || present()) return trace.result(Step::CheckCleanup,Kind::Check,ERROR_INVALID_DATA);
        trace.note(Step::CheckCleanup,Kind::Check);
    }
    return transaction.finish(true);
}

template<class Registered, class Present, class Verify>
UINT apply(const Request& request, Registered registered, Present present, Verify verify) {
    Trace local;
    return apply(request,registered,present,verify,local);
}
} // namespace maintenance
