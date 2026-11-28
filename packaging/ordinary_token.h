#pragma once
#include <windows.h>
#include <winsafer.h>
#include <string>

namespace flurux {

struct OwnedHandle {
    HANDLE value = nullptr;
    OwnedHandle() = default;
    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    ~OwnedHandle() { if (value) CloseHandle(value); }
};

inline DWORD integrity_level(HANDLE token, DWORD& rid) {
    struct { TOKEN_MANDATORY_LABEL label; BYTE sid[SECURITY_MAX_SID_SIZE]; } info{};
    DWORD used = 0;
    if (!GetTokenInformation(token, TokenIntegrityLevel, &info, sizeof(info), &used)) return GetLastError();
    auto sid = info.label.Label.Sid;
    if (!IsValidSid(sid) || !*GetSidSubAuthorityCount(sid)) return ERROR_INVALID_SID;
    rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
    return ERROR_SUCCESS;
}

// "Run as administrator" from the ordinary desktop keeps its dedicated VPN window.
// When the whole desktop is elevated, a normal double-click should open the full UI.
inline bool ordinary_desktop() {
    DWORD pid = 0;
    HWND desktop = GetShellWindow();
    if (!desktop || !GetWindowThreadProcessId(desktop, &pid)) return false;
    OwnedHandle shell, token;
    shell.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!shell.value || !OpenProcessToken(shell.value, TOKEN_QUERY, &token.value)) return false;
    DWORD rid = 0;
    return integrity_level(token.value, rid) == ERROR_SUCCESS && rid <= SECURITY_MANDATORY_MEDIUM_RID;
}

inline DWORD ordinary_token(OwnedHandle& result) {
    OwnedHandle current, limited;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &current.value))
        return GetLastError();
    TOKEN_ELEVATION_TYPE type{};
    DWORD used = 0;
    if (!GetTokenInformation(current.value, TokenElevationType, &type, sizeof(type), &used))
        return GetLastError();
    if (type == TokenElevationTypeFull) {
        TOKEN_LINKED_TOKEN linked{};
        if (!GetTokenInformation(current.value, TokenLinkedToken, &linked, sizeof(linked), &used))
            return GetLastError();
        limited.value = linked.LinkedToken;
    } else {
        // Windows may not issue a linked token for a built-in administrator or without UAC.
        SAFER_LEVEL_HANDLE level{};
        if (!SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &level, nullptr))
            return GetLastError();
        DWORD rc = SaferComputeTokenFromLevel(level, current.value, &limited.value, 0, nullptr)
            ? ERROR_SUCCESS : GetLastError();
        SaferCloseLevel(level);
        if (rc != ERROR_SUCCESS) return rc;
    }

    constexpr DWORD rights = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    if (!DuplicateTokenEx(limited.value, rights, nullptr, SecurityImpersonation, TokenPrimary, &result.value))
        return GetLastError();
    DWORD rid = 0;
    DWORD rc = integrity_level(result.value, rid);
    if (rc != ERROR_SUCCESS) return rc;
    if (rid > SECURITY_MANDATORY_MEDIUM_RID) {
        alignas(DWORD) BYTE medium[SECURITY_MAX_SID_SIZE]{};
        DWORD size = sizeof(medium);
        if (!CreateWellKnownSid(WinMediumLabelSid, nullptr, medium, &size)) return GetLastError();
        TOKEN_MANDATORY_LABEL label{{medium, SE_GROUP_INTEGRITY}};
        if (!SetTokenInformation(result.value, TokenIntegrityLevel, &label, sizeof(label) + size))
            return GetLastError();
    }

    // CheckTokenMembership requires an impersonation token when called with an explicit handle.
    OwnedHandle check;
    if (!DuplicateToken(result.value, SecurityIdentification, &check.value)) return GetLastError();
    alignas(DWORD) BYTE admins[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(admins);
    BOOL enabled = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &size) ||
        !CheckTokenMembership(check.value, admins, &enabled)) return GetLastError();
    return enabled ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
}

inline DWORD start_ordinary(HANDLE token, const wchar_t* exe, const std::wstring& arguments,
                            const wchar_t* directory, PROCESS_INFORMATION& child) {
    STARTUPINFOW si{sizeof(si)};
    struct Environment {
        LPWCH block = GetEnvironmentStringsW();
        ~Environment() { if (block) FreeEnvironmentStringsW(block); }
    } env;
    if (!env.block) return GetLastError();
    std::wstring line = arguments;
    if (CreateProcessAsUserW(token, exe, line.data(), nullptr, nullptr, FALSE, CREATE_UNICODE_ENVIRONMENT, env.block,
                             directory, &si, &child)) return ERROR_SUCCESS;
    DWORD rc = GetLastError();
    if (rc != ERROR_PRIVILEGE_NOT_HELD) return rc;
    line = arguments;
    if (CreateProcessWithTokenW(token, 0, exe, line.data(), CREATE_UNICODE_ENVIRONMENT, env.block, directory, &si, &child))
        return ERROR_SUCCESS;
    return GetLastError();
}
}  // namespace flurux
