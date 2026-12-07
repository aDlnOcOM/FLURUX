#pragma once

// Only the fixed runtime is shared with Flowseal. FLURUX owns the scopes and channel rules.
inline bool chat_ports(const wstring& ports) {
    if (ports.empty() || ports.size() > 191) return false;
    size_t start = 0;
    for (unsigned count = 0; count < 16; ++count) {
        auto end = ports.find(L',', start);
        auto part = ports.substr(start, end - start);
        auto dash = part.find(L'-');
        auto low = part.substr(0, dash);
        auto high = dash == wstring::npos ? low : part.substr(dash + 1);
        if (low.find_first_not_of(L"0123456789") != wstring::npos ||
            high.find_first_not_of(L"0123456789") != wstring::npos ||
            !valid_ports(low) || !valid_ports(high) || std::stoi(low) > std::stoi(high)) return false;
        if (end == wstring::npos) return true;
        start = end + 1;
    }
    return false;
}

// A port exception selects an action-free profile before either chat channel.
// The client supplies typed data only. Never concatenate an unchecked field into the command.
inline wstring chat_direct_profiles(const std::string& rules, bool text, bool voice) {
    wstring args;
    size_t start = 0;
    for (unsigned count = 0; start < rules.size(); ++count) {
        const auto end = rules.find('\n', start);
        require(count < 64 && end != std::string::npos && end - start <= 253);
        const auto line = rules.substr(start, end - start);
        start = end + 1;
        const auto sep = line.find(' ', 4);
        require(line.size() >= 7 && line[3] == ' ' && sep != std::string::npos);
        const auto proto = line.substr(0, 3);
        const auto net = line.substr(4, sep - 4);
        const auto raw_ports = line.substr(sep + 1);
        require(proto == "TCP" || proto == "UDP");
        require(net.find_first_not_of("0123456789abcdefABCDEF:./") == std::string::npos && ip_entry_ok(net));
        const wstring ports(raw_ports.begin(), raw_ports.end());
        require(chat_ports(ports));
        if ((proto == "TCP" && text) || (proto == "UDP" && voice)) {
            args += L" --name=FLURUX-direct-" + std::to_wstring(count + 1);
            args += (proto == "TCP" ? L" --filter-tcp=" : L" --filter-udp=") + ports;
            args += L" --ipset-ip=" + wstring(net.begin(), net.end()) + L" --new";
        }
    }
    return args;
}

inline void verify_chat_base(const fs::path& root) {
    require(small_text(root/L"version.txt", 16) == "2.0.0" &&
            sha(root/L"manifest.txt") == "788d52a9ef77b59dbc48404fa5c5028f2128586bf8ca21723052bd792394452e", ERROR_CRC);
}

inline wstring chat_capture(const RouteLists& lists,bool tcp) {
    std::vector<std::pair<int,int>> ranges;
    for(const auto& role:lists.ports)for(size_t p=0;p<role.size();++p){
        if((p==0)!=tcp || role[p].empty())continue;
        std::wistringstream stream(role[p]);wstring part;
        while(std::getline(stream,part,L',')){
            auto dash=part.find(L'-');
            int a=std::stoi(part), b=dash==wstring::npos?a:std::stoi(part.substr(dash+1));
            ranges.emplace_back(a,b);
        }
    }
    std::sort(ranges.begin(),ranges.end());
    std::vector<std::pair<int,int>> merged;
    for(auto range:ranges){
        if(merged.empty() || range.first>merged.back().second+1)merged.push_back(range);
        else merged.back().second=std::max(merged.back().second,range.second);
    }
    wstring result;
    for(auto range:merged){
        if(!result.empty())result+=L",";
        result+=std::to_wstring(range.first);
        if(range.first!=range.second)result+=L"-"+std::to_wstring(range.second);
    }
    return result.empty()?L"off":result;
}

inline wstring chat_arguments(const fs::path& root, const RouteLists& lists,
                              const wstring& tcp, const wstring& udp) {
    auto ports=lists.ports;
    if(lists.extended){
        require(tcp==chat_capture(lists,true) && udp==chat_capture(lists,false));
    }else{
        require((lists.text[0].empty()?tcp==L"off":chat_ports(tcp)) &&
                (lists.text[1].empty()?udp==L"off":chat_ports(udp)));
        if(tcp!=L"off")ports[0][0]=tcp;
        if(udp!=L"off")ports[1][1]=udp;
    }
    require(tcp!=L"off" || udp!=L"off");
    wstring args;
    if(tcp!=L"off")args=L"--wf-tcp-out="+tcp;
    if(udp!=L"off")args+=(args.empty()?L"":L" ")+wstring(L"--wf-udp-out=")+udp;
    for(auto file:{L"blobs.lua",L"zapret-lib.lua",L"zapret-antidpi.lua"})
        args+=L" --lua-init=@\""+(root/L"lua"/file).wstring()+L"\"";
    args+=chat_direct_profiles(lists.text[2],tcp!=L"off",udp!=L"off");
    auto file_arg=[&](const wchar_t* flag,const wchar_t* file) {
        return wstring(flag)+L"=\""+(root.parent_path()/file).wstring()+L"\"";
    };
    const auto excluded=lists.text[3].empty()?L"":file_arg(L" --ipset-exclude",chat_files[3]);
    const wchar_t* names[]={L"text",L"voice",L"media"};
    const wchar_t* actions[]={
        L" --out-range=-n3 --payload=all --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all",
        L" --out-range=-n2 --payload=all --lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all",
        L" --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6"
    };
    bool started=false;
    auto branch=[&](int r,int p,const wstring& scope,const wstring& filter,const wstring& action){
        if(started)args+=L" --new";
        started=true;
        args+=wstring(L" --name=FLURUX-")+names[r]+(p==0?L" --filter-tcp=":L" --filter-udp=")+ports[r][p];
        args+=filter+scope+excluded+action;
    };
    // Look up recognised QUIC before a generic UDP branch on the same port.
    for(int p:{2,0,1}){
        if(p!=1 && !ports[2][p].empty() && !lists.media[1].empty())
            branch(2,p,file_arg(L" --hostlist",L"chat-media-hosts.lst"),p==2?L" --filter-l7=quic":L" --filter-l7=tls,http",actions[p]);
        if(p==1 && lists.discord && !ports[1][1].empty())
            branch(1,1,L"",L" --filter-l7=discord,stun",L" --payload=discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6");
        for(int r=0;r<3;++r){
            if(ports[r][p].empty())continue;
            bool has_ips=r==2?!lists.media[0].empty():!lists.text[r].empty();
            require(has_ips || (r==2 && p!=1 && !lists.media[1].empty()) || (r==1 && p==1 && lists.discord));
            if(has_ips)branch(r,p,file_arg(L" --ipset",r==2?L"chat-media-ips.lst":chat_files[r]),p==2?L" --filter-l7=quic":L"",actions[p]);
        }
    }
    require(started && args.size()<31000);
    return args;
}
