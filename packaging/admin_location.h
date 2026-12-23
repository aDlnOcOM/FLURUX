#pragma once
#include <aclapi.h>
#include <msi.h>
#include <sddl.h>
#include <shlobj.h>
#include <filesystem>

namespace flurux {
namespace fs = std::filesystem;

// A directory above the installation may permit creating siblings without
// permitting removal of the protected FLURUX directory itself.
inline bool trustworthy(const fs::path& path, bool ancestor) {
    DWORD flags = GetFileAttributesW(path.c_str());
    if (flags == INVALID_FILE_ATTRIBUTES || (flags & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    PSID owner = nullptr; PACL acl = nullptr; PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
    auto trusted = [](PSID sid) {
        if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
        PWSTR text = nullptr;
        if (!ConvertSidToStringSidW(sid, &text)) return false;
        bool installer = wcscmp(text, L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464") == 0;
        LocalFree(text);
        return installer;
    };
    DWORD mask = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD |
                 FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
    if (!ancestor) mask |= FILE_WRITE_DATA | FILE_APPEND_DATA;
    bool safe = owner && acl && trusted(owner);
    for (DWORD i=0; safe && i<acl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(acl,i,&raw)) {safe=false; break;}
        auto ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceFlags & INHERIT_ONLY_ACE || ace->Header.AceType==ACCESS_DENIED_ACE_TYPE) continue;
        safe=ace->Header.AceType==ACCESS_ALLOWED_ACE_TYPE && (!(ace->Mask & mask) || trusted(&ace->SidStart));
    }
    LocalFree(descriptor);
    return safe;
}

inline bool system_program_files(const fs::path& path) {
    PWSTR known = nullptr;
    const auto hr = SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &known);
    const bool matches = SUCCEEDED(hr) && known &&
        CompareStringOrdinal(path.c_str(), -1, known, -1, TRUE) == CSTR_EQUAL;
    CoTaskMemFree(known);
    return matches;
}

// Keep the Windows Program Files directory from being renamed via DELETE_CHILD
// on the volume root. Never pass the handle to the Python process.
class InstallLock {
    HANDLE directory = INVALID_HANDLE_VALUE;

public:
    InstallLock() = default;
    InstallLock(const InstallLock&) = delete;
    InstallLock& operator=(const InstallLock&) = delete;
    ~InstallLock() {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
    }

    bool check_directories(const fs::path& root) {
        auto path = root.root_path();
        const auto relative = root.relative_path();
        if (!root.is_absolute() || relative.empty() || GetDriveTypeW(path.c_str()) != DRIVE_FIXED)
            return false;

        // Only the actual system folder directly below the drive can anchor this
        // check. Custom paths elsewhere must still pass the entire ancestor chain.
        const auto first = path / *relative.begin();
        const bool system = system_program_files(first);
        if (system) {
            if (directory != INVALID_HANDLE_VALUE ||
                (GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
            directory = CreateFileW(first.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (directory == INVALID_HANDLE_VALUE) return false;
        } else if (!trustworthy(path, true)) {
            return false;
        }
        for (const auto& part : relative) {
            if (part == L"." || part == L"..") return false;
            path /= part;
            if (!trustworthy(path, path != root && !(system && path == first))) return false;
        }
        return true;
    }
};

enum class InstallStatus { ok, unregistered, unsafe_directory, unsafe_component };

inline InstallStatus admin_tree(const fs::path& module, InstallLock& lock) {
    wchar_t launcher[32768]{};
    DWORD n = ARRAYSIZE(launcher);
    if (MsiGetComponentPathExW(L"{670D8AC3-5471-5723-97EF-D5CF18A9614E}",
            L"{33120448-451B-5A7A-8A5E-E610FEAC65FD}", nullptr, MSIINSTALLCONTEXT_MACHINE,
            launcher, &n) != INSTALLSTATE_LOCAL ||
        CompareStringOrdinal(launcher, -1, module.c_str(), -1, TRUE) != CSTR_EQUAL)
        return InstallStatus::unregistered;

    const auto root = module.parent_path();
    if (!lock.check_directories(root)) return InstallStatus::unsafe_directory;
    for (auto name : {L"FLURUX.exe", L"run.pyw", L"src", L"runtime"}) {
        const auto p = root / name;
        if (!trustworthy(p, false)) return InstallStatus::unsafe_component;
        if (fs::is_directory(p)) {
            for (const auto& item : fs::recursive_directory_iterator(p)) {
                if (!trustworthy(item.path(), false)) return InstallStatus::unsafe_component;
            }
        }
    }
    return InstallStatus::ok;
}
}
