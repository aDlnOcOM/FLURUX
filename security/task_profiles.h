#pragma once

// Only the authenticated General template supplies Lua and upstream voice/WS rules.
inline wstring task_arguments(const fs::path& root, const wstring& rules, const RouteLists& lists,
                              const wstring& tcp, const wstring& udp) {
    require(rules.size()==4 && rules[0]>=L'0' && rules[0]<=L'7' &&
            rules[1]>=L'0' && rules[1]<=L'4' && (rules[2]==L'0' || rules[2]==L'1') &&
            rules[3]>=L'0' && rules[3]<=L'4' && valid_ports(tcp) && valid_ports(udp));
    const wchar_t* ws[]={L"ws-disorder", L"ws-disorder2", L"ws-fake"};
    const auto base=flow_arguments(root,L"general",L"off",
        rules[0]>=L'5' ? ws[rules[0]-L'5'] : L"disabled",lists);
    const wstring divider=L" --new ";
    size_t start=0;
    std::vector<wstring> pieces;
    for (;;) {
        const auto end=base.find(divider,start);
        pieces.push_back(base.substr(start,end==wstring::npos ? end : end-start));
        if(end==wstring::npos)break;
        start=end+divider.size();
    }
    require(pieces.size()>=3 && pieces[0].find(L"--template=i")!=wstring::npos &&
            pieces[1].find(L"--template=h")!=wstring::npos);
    auto header=pieces[0];
    auto replace_ports=[&](const wstring& flag,const wstring& ports) {
        auto pos=header.find(flag);
        require(pos!=wstring::npos);
        pos+=flag.size();
        auto end=header.find(L' ',pos);
        require(end!=wstring::npos);
        header.replace(pos,end-pos,ports);
    };
    replace_ports(L"--wf-tcp-out=",tcp+L",443");
    replace_ports(L"--wf-udp-out=",udp+(rules[2]==L'1' ? L",443,19294-19344,50000-50100" : L",443"));
    wstring args=header+divider+pieces[1];
    bool enabled=false;
    auto append=[&](const wstring& branch){args+=divider+branch;enabled=true;};
    auto upstream=[&](const wstring& name){
        auto it=std::find_if(pieces.begin()+2,pieces.end(),[&](const wstring& p){return p.rfind(name,0)==0;});
        require(it!=pieces.end());
        append(*it);
    };
    const wstring video=L"googlevideo.com";
    const wstring images=L"ytimg.com,ggpht.com,media.discordapp.net,cdn.discordapp.com";
    wstring excluded;
    for(size_t idx:{1u,3u}){
        if(!lists.text[idx].empty())excluded+=(idx==1?L" --hostlist-exclude=\"":L" --ipset-exclude=\"")+
            (root.parent_path()/list_files[idx]).wstring()+L"\"";
    }
    auto method=[&](wchar_t id,const wstring& scope,const wstring& tp,const wstring& up) {
        if(id==L'0')return;
        const bool disorder=id==L'2' || id==L'4';
        append(L"--filter-tcp="+tp+L" --filter-l7=tls "+scope+excluded+
            L" --import=h --payload=tls_client_hello --lua-desync="+
            (disorder?L"multidisorder":L"multisplit")+L":pos=1,midsld");
        if(id==L'3' || id==L'4')
            append(L"--filter-udp="+up+L" --filter-l7=quic "+scope+excluded+
                L" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6");
    };
    if(rules[0]>=L'5')upstream(L"--name=GooglevideoWS ");
    else method(rules[0],L"--hostlist-domains="+video,L"443",L"443");
    method(rules[1],L"--hostlist-domains="+images,L"443",L"443");
    if(rules[2]==L'1')upstream(L"--name=\"Discord Voice\" ");
    const auto skip=L" --hostlist-exclude-domains="+video+L","+images;
    for(size_t idx:{0u,2u}){
        if(lists.text[idx].empty())continue;
        const auto path=(root.parent_path()/list_files[idx]).wstring();
        method(rules[3],(idx==0?L"--hostlist=\"":L"--ipset=\"")+path+L"\""+skip,tcp,udp);
    }
    require(enabled && args.size()<30000);
    return args;
}
