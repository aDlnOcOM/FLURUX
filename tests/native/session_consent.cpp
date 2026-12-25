// Offline protocol test. Never runs Guard, requests elevation or changes policy.
// cl /std:c++17 /utf-8 /EHsc /W4 /DUNICODE /D_UNICODE session_consent.cpp advapi32.lib bcrypt.lib
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cassert>
#include <cstdio>
#include "../../packaging/session_consent.h"

using namespace flurux::consent;

int wmain(int argc, wchar_t** argv) {
    using flurux::InstallStatus;
    constexpr InstallStatus failures[] = {InstallStatus::unregistered, InstallStatus::unsafe_ancestor,
                                         InstallStatus::unsafe_directory, InstallStatus::unsafe_component};
    static_assert(install_failure(InstallStatus::unregistered).error == (1ULL << 32 | 1610));
    static_assert(install_failure(InstallStatus::unsafe_ancestor).error == (2ULL << 32 | 5));
    static_assert(install_failure(InstallStatus::unsafe_directory).error == (3ULL << 32 | 5));
    static_assert(install_failure(InstallStatus::unsafe_component).error == (4ULL << 32 | 1338));
    const std::string id(32, 'a');
    assert(flurux::rights_status(FALSE, SECURITY_MANDATORY_MEDIUM_RID) == 0x102e4);
    assert(flurux::rights_status(FALSE, SECURITY_MANDATORY_HIGH_RID) == 0x102e4);
    assert(flurux::rights_status(TRUE, SECURITY_MANDATORY_MEDIUM_RID) == 0x461e02e4);
    assert(flurux::rights_status(TRUE, SECURITY_MANDATORY_HIGH_RID) == ERROR_SUCCESS);
    const auto bench = "benchmark|123|" + id + "|" + id;
    assert(parse(bench, 123).question);
    assert(!parse(bench, 124).question);
    assert(parse("adaptive-v2|123|" + id + "|" + id + "|flx-0110011004|443|443|both|0", 123).question);
    assert(parse("zapret|123|" + id + "|disorder_quic|" + id + "|443,8443|443|both|package|2", 123).question);
    assert(parse("components|chat-" + id, 123).components);
    for (const auto* s : {"components|remove", "components|chat-remove", "components|rollback"})
        assert(parse(s, 123).components);
    for (const auto* s : {"", "unlock", "lock", "install-engine", "verify-flow", "components|test",
                           "components|remove|extra", "components|rollback ", "components|../file",
                           "components|\"remove\"", "components||remove", "components|--remove"})
        assert(!parse(s, 123).question);
    assert(!parse(bench + "|extra", 123).question);
    assert(!parse(bench + std::string(1, '\0'), 123).question);
    assert(!parse(std::string(capacity + 1, 'a'), 123).question);
    if (argc == 1) return 0;
    if (argc != 3) return 2;
    Session session;
    if (!session.open()) { std::printf("open %lu\n", GetLastError()); return 3; }
    PROCESS_INFORMATION pi{};
    STARTUPINFOW startup{sizeof(startup)};
    wstring args = L"\"" + wstring(argv[1]) + L"\" -I -B \"" + argv[2] + L"\" --consent-client";
    if (!CreateProcessW(argv[1], args.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &pi))
        return 4;
    CloseHandle(pi.hThread);
    int count = 0;
    session.serve(pi.hProcess, [&](DWORD pid, const Request& request) -> Reply {
        flurux::OwnedHandle client;
        client.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE, FALSE, pid);
        assert(client.value && session.requester(client.value, pi, argv[1]));
        assert(!session.requester(client.value, pi, L"C:\\unexpected.exe"));
        assert(request.question);
        ++count;
        if (count > 4 && count <= 8) return install_failure(failures[count - 5]);
        if (request.components) return {ERROR_CANCELLED};
        HANDLE copy = nullptr;
        assert(DuplicateHandle(GetCurrentProcess(), pi.hProcess, client.value, &copy,
                               SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0));
        return {0, reinterpret_cast<ULONG_PTR>(copy)};
    });
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    std::printf("requests=%d, client=%lu\n", count, code);
    return code || count != 8 ? 5 : 0;
}
