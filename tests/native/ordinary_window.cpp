// Run as a standard user or administrator; only this fixed test executable is launched.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <filesystem>
#include <cstdio>
#include "../../packaging/ordinary_token.h"

struct Identity {
    TOKEN_USER user;
    BYTE space[SECURITY_MAX_SID_SIZE];
};
int wmain(int argc, wchar_t** argv) {
    if (argc==2 && std::wstring(argv[1])==L"/child") {
        flurux::OwnedHandle token;
        if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.value)) return 1;
        DWORD rid=0;
        return IsUserAnAdmin() || flurux::integrity_level(token.value,rid) || rid>SECURITY_MANDATORY_MEDIUM_RID;
    }
    if (argc!=1) return 2;
    flurux::OwnedHandle current, limited;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&current.value)) return 3;
    DWORD rc=flurux::ordinary_token(limited);
    if (rc) { std::printf("ordinary_token: %lu\n",rc);return 4; }
    Identity parent{}, child{};
    DWORD used=0, parentSession=0, childSession=0;
    if (!GetTokenInformation(current.value,TokenUser,&parent,sizeof(parent),&used) ||
        !GetTokenInformation(limited.value,TokenUser,&child,sizeof(child),&used) ||
        !EqualSid(parent.user.User.Sid,child.user.User.Sid) ||
        !GetTokenInformation(current.value,TokenSessionId,&parentSession,sizeof(parentSession),&used) ||
        !GetTokenInformation(limited.value,TokenSessionId,&childSession,sizeof(childSession),&used) ||
        parentSession!=childSession) return 5;
    auto exe=std::filesystem::absolute(argv[0]);
    PROCESS_INFORMATION pi{};
    rc=flurux::start_ordinary(limited.value,exe.c_str(),L"\""+exe.wstring()+L"\" /child",exe.parent_path().c_str(),pi);
    if (rc) {std::printf("start_ordinary: %lu\n",rc);return 6;}
    CloseHandle(pi.hThread);
    DWORD exitCode=1;
    if (WaitForSingleObject(pi.hProcess,10000)==WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess,&exitCode);
    CloseHandle(pi.hProcess);
    std::printf("parent admin=%d; same SID/session; child admin/IL check=%lu\n",IsUserAnAdmin(),exitCode);
    return exitCode?7:0;
}
