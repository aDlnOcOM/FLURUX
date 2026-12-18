// Build the same arguments as the packaged guard for three fixed offline test cases.
// This program only writes UTF-16 argument strings to a pipe. It never launches an engine.
#define wmain guard_entry_for_build_only
#include "../security/guard.cpp"
#undef wmain

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) return 2;
    try {
        const fs::path root = argv[1];
        verify_chat_base(root);
        verify_flow(root, false);
        RouteLists empty{};
        wstring text;
        for (const wstring flags : {L"11101", L"10000", L"01100"}) {
            for (wchar_t method : wstring(L"012")) {
                const wstring code = wstring(L"flx-") + method + flags + L"1004";
                text += flurux_arguments(root, code, empty, L"443",
                                         flags.back() == L'1' ? L"443" : L"off") + L"\n";
            }
        }
        DWORD written = 0;
        const auto size = static_cast<DWORD>(text.size() * sizeof(wchar_t));
        return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text.data(), size, &written, nullptr)
                   && written == size ? 0 : 1;
    } catch (...) {
        return 1;
    }
}
