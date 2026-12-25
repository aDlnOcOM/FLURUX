// Unprivileged. Pass /installed to check the machine's registered copy as well.
// This test never launches FLURUX, requests elevation or changes any ACL.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include "../../packaging/admin_location.h"

namespace fs = std::filesystem;
using flurux::InstallLock;
using flurux::InstallStatus;

int wmain(int argc, wchar_t** argv) {
    PWSTR known = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &known))) return 1;
    const fs::path programs(known);
    CoTaskMemFree(known);
    if (!flurux::system_program_files(programs) ||
        flurux::system_program_files(programs.root_path()) ||
        flurux::system_program_files(fs::temp_directory_path() / programs.filename())) return 2;

    InstallLock invalid;
    if (invalid.check_directories(L"relative") ||
        invalid.check_directories(programs.root_path())) return 3;
    const auto temp = fs::temp_directory_path().lexically_normal();
    const auto userDir = temp.has_filename() ? temp : temp.parent_path();
    if (!flurux::trustworthy(userDir, false) && invalid.check_directories(userDir)) return 4;
    if (flurux::admin_tree(temp / L"FLURUX.exe", invalid) != InstallStatus::unregistered) return 5;

    if (invalid.directory_status(L"relative") != InstallStatus::unsafe_directory) return 10;
    if (!flurux::trustworthy(userDir, true)) {
        const auto target = userDir / L"FLURUX-Check-Only";
        if (flurux::InstallLock{}.existing_parents_ready(target) ||
            flurux::InstallLock{}.directory_status(target) != InstallStatus::unsafe_ancestor) return 11;
    }
    if (!flurux::InstallLock{}.existing_parents_ready(programs / L"FLURUX-Check-Only")) return 12;
    if (argc == 1) return 0;
    if (argc != 2 || std::wstring(argv[1]) != L"/installed") return 6;
    wchar_t launcher[32768]{};
    DWORD n = ARRAYSIZE(launcher);
    if (MsiGetComponentPathExW(L"{670D8AC3-5471-5723-97EF-D5CF18A9614E}",
            L"{33120448-451B-5A7A-8A5E-E610FEAC65FD}", nullptr, MSIINSTALLCONTEXT_MACHINE,
            launcher, &n) != INSTALLSTATE_LOCAL) return 7;
    InstallLock installed, renamed;
    const auto result = flurux::admin_tree(launcher, installed);
    std::wprintf(L"Registered launcher: %ls\nVolume ACL accepted: %d, installation accepted: %d\n",
        launcher, flurux::trustworthy(programs.root_path(), true), result == InstallStatus::ok);
    if (result != InstallStatus::ok) return 8;
    const auto copy = fs::path(launcher).parent_path() / L"copy.exe";
    if (flurux::admin_tree(copy, renamed) != InstallStatus::unregistered) return 9;
    return 0;
}
