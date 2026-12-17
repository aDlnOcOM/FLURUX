#pragma once

// Wire format: flx-MYDVHQTTUU. Only fixed flags and validated port lists reach winws2.
inline wstring flurux_arguments(const fs::path& root,const wstring& code,const RouteLists& lists,
                                const wstring& tcp,const wstring& udp) {
    require(code.size()==14 && code.rfind(L"flx-",0)==0 && code[4]>=L'0' && code[4]<=L'2');
    for(size_t i=5;i<code.size();++i) require(code[i]>=L'0' && code[i]<=(i<10?L'1':L'9'));
    const bool youtube=code[5]==L'1', discord=code[6]==L'1', voice=code[7]==L'1';
    const bool custom=code[8]==L'1', quic=code[9]==L'1', web=youtube || discord || custom;
    const int t=std::stoi(code.substr(10,2)), u=std::stoi(code.substr(12,2));
    require(t>=1 && t<=20 && u>=1 && u<=10 && (web || voice) && (!quic || web));
    require((web?valid_ports(tcp):tcp==L"off") && (quic?valid_ports(udp):udp==L"off"));
    require(!custom || youtube || discord || !lists.text[0].empty() || !lists.text[2].empty());
    const wstring voice_ports=L"19294-19344,50000-50100";
    wstring args;
    if(web)args=L"--wf-tcp-out="+tcp;
    if(quic || voice){
        if(web)args+=L" ";
        args+=L"--wf-udp-out=";
        if(quic)args+=udp;
        if(quic && voice)args+=L",";
        if(voice)args+=voice_ports;
    }
    for(auto file:{L"blobs.lua",L"zapret-lib.lua",L"zapret-antidpi.lua"})
        args+=L" --lua-init=@\""+(root/L"lua"/file).wstring()+L"\"";
    auto path=[&](size_t i){return L"\""+(root.parent_path()/list_files[i]).wstring()+L"\"";};
    wstring ip_ex,host_ex;
    if(!lists.text[3].empty())ip_ex=L" --ipset-exclude="+path(3);
    if(!lists.text[1].empty())host_ex=L" --hostlist-exclude="+path(1);
    bool first=true;
    auto branch=[&](const wstring& rule,int limit,const wstring& action){
        args+=first?L" ":L" --new ";
        first=false;
        args+=rule+ip_ex+L" --in-range=x --out-range=-d"+std::to_wstring(limit)+L" --payload="+action;
    };
    // The driver limits directions/ports. The C engine gates Lua by data packet and payload.
    if(voice)branch(L"--filter-udp="+voice_ports+L" --filter-l7=discord,stun",u,
        L"discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6");
    const wchar_t* methods[]={L"multisplit:pos=1,midsld",L"multidisorder:pos=1,midsld",
        L"multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda"};
    auto site=[&](const wstring& scope){
        branch(L"--filter-tcp="+tcp+L" --filter-l7=tls "+scope+host_ex,t,
            wstring(L"tls_client_hello --lua-desync=")+methods[code[4]-L'0']);
        if(quic)branch(L"--filter-udp="+udp+L" --filter-l7=quic "+scope+host_ex,u,
            L"quic_initial --lua-desync=fake:blob=quic_google:repeats=6");
    };
    if(youtube)site(L"--hostlist-domains=youtube.com,youtu.be,googlevideo.com,ytimg.com,ggpht.com");
    if(discord)site(L"--hostlist-domains=discord.com,discord.gg,discordapp.net,discordapp.com,discord.media");
    if(custom && !lists.text[0].empty())site(L"--hostlist="+path(0));
    if(custom && !lists.text[2].empty())site(L"--ipset="+path(2));
    require(!first && args.size()<30000);
    return args;
}
