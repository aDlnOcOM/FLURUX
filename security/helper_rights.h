#pragma once
#include <windows.h>

namespace flurux {
struct OwnedHandle {
    HANDLE value = nullptr;
    OwnedHandle() = default;
    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    ~OwnedHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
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

// Same stage tags as component_status.py. TokenElevationTypeDefault alone
// says nothing about membership (it also describes an unsplit full admin).
inline DWORD rights_status(BOOL enabled, DWORD rid) {
    if (!enabled) return 0x10000 | ERROR_ELEVATION_REQUIRED;
    if (rid < SECURITY_MANDATORY_HIGH_RID) return 0x461e0000 | ERROR_ELEVATION_REQUIRED;
    return ERROR_SUCCESS;
}

inline DWORD helper_rights() {
    constexpr DWORD query = 0x461f0000;
    alignas(DWORD) BYTE admins[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(admins);
    BOOL enabled = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &size) ||
        !CheckTokenMembership(nullptr, admins, &enabled))
        return query | GetLastError();
    OwnedHandle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value))
        return query | GetLastError();
    DWORD rid = 0;
    const DWORD error = integrity_level(token.value, rid);
    return error ? query | error : rights_status(enabled, rid);
}
} // namespace flurux
