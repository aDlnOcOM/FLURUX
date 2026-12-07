#pragma once

struct RouteLists {
    static constexpr DWORD capacity = 1024 * 1024;
    std::array<std::string, 4> text;
    std::array<std::string, 2> media; // Numerical networks and TLS/QUIC host names.
    std::array<std::array<wstring,3>,3> ports{}; // Text, voice, media × TCP, UDP, QUIC.
    bool extended=false, discord=false;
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

inline bool chat_ports(const wstring& ports);

inline void read_chat_rules(RouteLists& lists) {
    std::string data;
    data.swap(lists.text[2]);
    for(size_t pos=0;pos<data.size();){
        const auto end=data.find('\n',pos);
        require(end!=std::string::npos && end>pos && end-pos<=255);
        auto line=data.substr(pos,end-pos);pos=end+1;
        require(line.find('\0')==std::string::npos);
        if(line.rfind("I ",0)==0 || line.rfind("H ",0)==0){
            const auto entry=line.substr(2);
            if(line[0]=='I'){
                require(ip_entry_ok(entry));
                auto slash=entry.find('/');
                require(slash==std::string::npos || std::stoi(entry.substr(slash+1))>0);
            } else require(entry.find(',')==std::string::npos && entry.find('.')!=std::string::npos &&
                           domains_ok(wstring(entry.begin(),entry.end())));
            lists.media[line[0]=='I'?0:1]+=entry+"\n";
        }else if(line=="D discord"){
            require(!lists.discord);lists.discord=true;
        }else if(line.rfind("P ",0)==0){
            std::istringstream input(line.substr(2));
            std::string role,proto,ports,tail;
            require(static_cast<bool>(input>>role>>proto>>ports) && !(input>>tail));
            const int r=role=="text"?0:role=="voice"?1:role=="media"?2:-1;
            const int p=proto=="TCP"?0:proto=="UDP"?1:proto=="QUIC"?2:-1;
            const wstring value(ports.begin(),ports.end());
            require(r>=0 && p>=0 && lists.ports[r][p].empty() && chat_ports(value));
            lists.ports[r][p]=value;lists.extended=true;
        }else{
            lists.text[2]+=line+"\n";
            require(lists.text[2].size()<=64*254);
        }
    }
    require(lists.extended || (!lists.discord && lists.media[0].empty() && lists.media[1].empty()));
}

inline RouteLists read_lists(const wstring& nonce, bool allow_empty=false, bool chat=false) {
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
        if (chat && i == 2) {
            read_chat_rules(lists);
            continue;
        }
        for (size_t start = 0; start < text.size();) {
            auto end = text.find('\n', start);
            require(end != std::string::npos && end > start && end - start <= 253);
            auto item = text.substr(start, end - start);
            require(item.find('\0') == std::string::npos && item.find(',') == std::string::npos);
            if (chat && i < 2 && item.find('/') != std::string::npos) {
                require(ip_entry_ok(item) && std::stoi(item.substr(item.find('/') + 1)) > 0);
            } else if (i < 2 && !chat) require(domains_ok(wstring(item.begin(), item.end())));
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

inline constexpr std::array<const wchar_t*, 4> chat_files{
    L"chat-text.lst", L"chat-voice.lst", nullptr, L"chat-exclude.lst"
};

// Only fixed names under the protected Security directory. The engine lock covers their lifetime.
struct ActiveLists {
    fs::path directory;
    std::array<const wchar_t*, 6> names{};
    explicit ActiveLists(const fs::path& dir, bool chat=false) : directory(dir) {
        const auto& base=chat?chat_files:list_files;
        std::copy(base.begin(),base.end(),names.begin());
        if(chat){names[4]=L"chat-media-ips.lst";names[5]=L"chat-media-hosts.lst";}
    }
    void write(const RouteLists& lists) {
        struct Descriptor {
            PSECURITY_DESCRIPTOR ptr = nullptr;
            ~Descriptor() { if (ptr) LocalFree(ptr); }
        } security;
        engine_checked(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &security.ptr, nullptr));
        SECURITY_ATTRIBUTES attrs{sizeof(attrs), security.ptr, FALSE};
        for (size_t i = 0; i < names.size(); ++i) {
            if (!names[i]) continue; // Port exceptions are compiled in memory.
            auto path = directory / names[i];
            if (!DeleteFileW(path.c_str())) {
                DWORD err = GetLastError();
                require(err == ERROR_FILE_NOT_FOUND, err);
            }
            const auto& data = i<4 ? lists.text[i] : lists.media[i-4];
            if (data.empty()) continue;
            Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attrs, CREATE_NEW,
                                    FILE_ATTRIBUTE_TEMPORARY, nullptr));
            require(file.h != INVALID_HANDLE_VALUE, GetLastError());
            DWORD written = 0;
            engine_checked(WriteFile(file.h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr));
            require(written == data.size(), ERROR_WRITE_FAULT);
        }
    }
    ~ActiveLists() { for (auto name : names) if (name) DeleteFileW((directory / name).c_str()); }
};
