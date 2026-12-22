// Exercise the exact bootstrapper transaction with an isolated per-user fixture.
// The test runner supplies a unique product code, redirected folders and MSI.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msi.h>
#include <cstdio>
#include <filesystem>
#include "../../packaging/maintenance.h"
#include "../../packaging/setup_inventory.h"

namespace fs = std::filesystem;

int wmain(int argc, wchar_t** argv) {
    if (argc != 9) return 1;
    const std::wstring op = argv[1];
    const fs::path root = fs::canonical(argv[2]);
    const fs::path msi = fs::canonical(argv[3]);
    const fs::path app = argv[4], system = argv[5];
    const std::wstring code = argv[6];
    if (code.size() != 38 || !_wcsicmp(code.c_str(), L"{670D8AC3-5471-5723-97EF-D5CF18A9614E}") ||
        !_wcsicmp(code.c_str(), L"{531D4819-7A03-54ED-9C76-2253D58E3D35}"))
        return 2;
    for (const auto& dir : {msi, app, system}) {
        auto rel = fs::weakly_canonical(dir).lexically_relative(root);
        if (rel.empty() || rel == L"." || *rel.begin() == L"..") return 3;
    }
    if (root.filename().native().find(L"life-") != 0) return 4;
    const auto link = app.filename() == L"FLURUX Dev" ? L"FLURUX Dev.lnk" : L"FLURUX.lnk";
    const auto menu = root / L"menu" / link, desktop = root / L"desktop" / link;
    const auto module = LoadLibraryExW(argv[7], nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!module) return 5;
    MsiSetInternalUI(INSTALLUILEVEL_NONE, nullptr);
    MsiEnableLogW(0x1fff, (root / (op + L"-transaction.log")).c_str(), 0);
    auto registered = [&]() {
        return MsiQueryProductStateW(code.c_str()) == INSTALLSTATE_DEFAULT;
    };
    auto present = [&]() {
        return inventory::inspect(module, app, system, true).different ||
            fs::exists(menu) || fs::exists(desktop);
    };
    auto verify = [&]() {
        const auto result = inventory::inspect(module, app, system);
        std::printf("Verified %lu files, mismatches %lu\n", result.checked, result.different);
        INSTALLSTATE state = INSTALLSTATE_UNKNOWN;
        const auto rc = MsiQueryFeatureStateExW(code.c_str(), nullptr, MSIINSTALLCONTEXT_USERUNMANAGED,
                                                 L"Application", &state);
        return op != L"rollback" && !result.different && rc == ERROR_SUCCESS &&
            state == INSTALLSTATE_LOCAL && fs::exists(menu) && fs::exists(desktop);
    };
    if (registered() != (std::wstring(argv[8]) == L"registered")) return 6;
    maintenance::Request request{code.c_str(), msi, app, registered(), op == L"remove", true};
    wchar_t version[64]{};
    DWORD size=ARRAYSIZE(version);
    if (request.installed && MsiGetProductInfoExW(request.code,nullptr,MSIINSTALLCONTEXT_USERUNMANAGED,
            INSTALLPROPERTY_VERSIONSTRING,version,&size)!=ERROR_SUCCESS) return 7;
    diagnostic::Trace trace;
    trace.action(request.remove ? diagnostic::Action::Remove : diagnostic::Action::Update);
    const auto rc = maintenance::apply(request, registered, present, verify,trace);
    const auto restored=maintenance::check_rollback(trace,request,version,MSIINSTALLCONTEXT_USERUNMANAGED);
    std::printf("Post-rollback registration check %u\n",restored);
    std::printf("MSI returned %u, registered %d\n", rc, int(registered()));
    FreeLibrary(module);
    return static_cast<int>(restored == ERROR_SUCCESS ? rc : restored);
}
