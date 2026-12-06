#pragma once

struct RouteLists {
    static constexpr DWORD capacity = 1024 * 1024;
    std::array<std::string, 4> text;
};

inline bool ip_entry_ok(const std::string& entry) {
    auto slash = entry.find('/');
    auto addr = entry.substr(0, slash);
    IN6_ADDR binary{};
    bool ipv6 = addr.find(':') != std::string::npos;
    if (InetPtonA(ipv6 ? AF_INET6 : AF_INET, addr.c_str(), &binary) != 1) return false;
    if (slash == std::string::npos) return true;
    auto bits = entry.substr(slash + 1);
    if (bits.empty() || bits.size() > 3 || bits.find_first_not_of("0123456789") != std::string::npos)
        return false;
    return std::stoi(bits) <= (ipv6 ? 128 : 32);
}

inline RouteLists read_lists(const wstring& nonce, bool allow_empty=false) {
    require(nonce.size() == 32 && nonce.find_first_not_of(L"0123456789abcdef") == wstring::npos);
    Handle mapping(OpenFileMappingW(FILE_MAP_READ, FALSE, (L"Local\\FLURUX-lists-" + nonce).c_str()));
    require(mapping.h != nullptr, GetLastError());
    struct View {
        const char* p;
        ~View() { if (p) UnmapViewOfFile(p); }
    } view{static_cast<const char*>(MapViewOfFile(mapping.h, FILE_MAP_READ, 0, 0, 16 + RouteLists::capacity))};
    require(view.p != nullptr, GetLastError());
    std::array<DWORD, 4> sizes{};
    std::memcpy(sizes.data(), view.p, sizeof(sizes));
    RouteLists lists;
    DWORD offset = 0;
    for (size_t i = 0; i < sizes.size(); ++i) {
        require(sizes[i] <= RouteLists::capacity - offset);
        auto& text = lists.text[i];
        text.assign(view.p + 16 + offset, sizes[i]);
        offset += sizes[i];
        for (size_t start = 0; start < text.size();) {
            auto end = text.find('\n', start);
            require(end != std::string::npos && end > start && end - start <= 253);
            auto item = text.substr(start, end - start);
            require(item.find('\0') == std::string::npos && item.find(',') == std::string::npos);
            if (i < 2) require(domains_ok(wstring(item.begin(), item.end())));
            else require(ip_entry_ok(item));
            start = end + 1;
        }
    }
    require(allow_empty || !lists.text[0].empty() || !lists.text[2].empty());
    return lists;
}

inline constexpr std::array<const wchar_t*, 4> list_files{
    L"active-domains.lst", L"active-excluded-domains.lst", L"active-ips.lst", L"active-excluded-ips.lst"
};

// Only fixed names under the protected Security directory. The engine lock covers their lifetime.
struct ActiveLists {
    fs::path directory;
    explicit ActiveLists(const fs::path& dir) : directory(dir) {}
    void write(const RouteLists& lists) {
        struct Descriptor {
            PSECURITY_DESCRIPTOR ptr = nullptr;
            ~Descriptor() { if (ptr) LocalFree(ptr); }
        } security;
        engine_checked(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &security.ptr, nullptr));
        SECURITY_ATTRIBUTES attrs{sizeof(attrs), security.ptr, FALSE};
        for (size_t i = 0; i < list_files.size(); ++i) {
            auto path = directory / list_files[i];
            if (!DeleteFileW(path.c_str())) {
                DWORD err = GetLastError();
                require(err == ERROR_FILE_NOT_FOUND, err);
            }
            const auto& data = lists.text[i];
            if (data.empty()) continue;
            Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attrs, CREATE_NEW,
                                    FILE_ATTRIBUTE_TEMPORARY, nullptr));
            require(file.h != INVALID_HANDLE_VALUE, GetLastError());
            DWORD written = 0;
            engine_checked(WriteFile(file.h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr));
            require(written == data.size(), ERROR_WRITE_FAULT);
        }
    }
    ~ActiveLists() { for (auto name : list_files) DeleteFileW((directory / name).c_str()); }
};
