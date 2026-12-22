#pragma once
// Only templates from the authenticated, administrator-owned release can supply engine arguments.
inline std::string small_text(const fs::path& path, uintmax_t limit){
    require(fs::is_regular_file(path) && fs::file_size(path)<=limit);
    std::ifstream stream(path,std::ios::binary);
    require(stream.good());
    return std::string(std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>());
}
inline void verify_flow(const fs::path& root,bool acl){
    if(acl)secure(root);
    std::set<fs::path> present;
    for(const auto& item:fs::recursive_directory_iterator(root)){
        require(!(GetFileAttributesW(item.path().c_str())&FILE_ATTRIBUTE_REPARSE_POINT));
        if(acl)secure(item.path());
        if(!item.is_directory())present.insert(item.path().lexically_relative(root));
        require(present.size()<=1000);
    }
    require(present.erase(L"manifest.txt")==1);
    auto text=small_text(root/L"manifest.txt",192*1024);
    std::istringstream lines(text);
    std::string line;
    while(std::getline(lines,line)){
        require(line.size()>65 && line[64]==' ' &&
                line.substr(0,64).find_first_not_of("0123456789abcdef")==std::string::npos);
        auto name=line.substr(65);
        require(name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._/")==std::string::npos);
        auto key=fs::path(name).make_preferred();
        require(present.erase(key)==1);
        require(sha(root/key)==line.substr(0,64),ERROR_CRC);
    }
    require(present.empty() && fs::is_regular_file(root/L"bin"/L"winws2.exe"));
    verify_windows_engine(root/L"bin");
}
inline void substitute(wstring& text,const wstring& old,const wstring& replacement){
    for(size_t i=0;(i=text.find(old,i))!=wstring::npos;i+=replacement.size())
        text.replace(i,old.size(),replacement);
}
inline wstring template_text(const fs::path& path){
    auto bytes=small_text(path,24000);
    return wstring(bytes.begin(),bytes.end());
}
inline wstring flow_arguments(const fs::path& root,const wstring& profile,const wstring& game,
                              const wstring& youtube,const RouteLists& lists,const wstring& ipset=L"package"){
    require(!profile.empty() && profile.size()<=48 &&
            profile.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789-")==wstring::npos);
    require(game==L"off" || game==L"tcp" || game==L"udp" || game==L"both");
    require(youtube==L"disabled" || youtube==L"ws-fake" || youtube==L"ws-disorder" || youtube==L"ws-disorder2");
    auto args=template_text(root/L"profiles"/(profile+L".txt"));
    substitute(args,L"%GameFilterTCP%",game==L"tcp" || game==L"both"?L"1024-65535":L"12");
    substitute(args,L"%GameFilterUDP%",game==L"udp" || game==L"both"?L"1024-65535":L"12");
    substitute(args,L"%YoutubeWSOptions%",template_text(root/L"ws"/(youtube+L"-options.txt")));
    substitute(args,L"%YoutubeWSProfile%",template_text(root/L"ws"/(youtube+L"-profile.txt")));
    const wchar_t* entries[]={L"--hostlist=\"../lists/list-general-user.txt\"",
                              L"--hostlist-exclude=\"../lists/list-exclude-user.txt\"",
                              L"--ipset-exclude=\"../lists/ipset-exclude-user.txt\""};
    substitute(args,entries[0],lists.text[0].empty()?L"":L"--hostlist=../../active-domains.lst");
    substitute(args,entries[1],L"");
    substitute(args,entries[2],L"");
    // Apply user exclusions to every traffic branch, including the publisher's game and WS profiles.
    wstring exclusions;
    if(!lists.text[1].empty())exclusions+=L" --hostlist-exclude=../../active-excluded-domains.lst";
    if(!lists.text[3].empty())exclusions+=L" --ipset-exclude=../../active-excluded-ips.lst";
    for(auto protocol:{L" --filter-tcp=",L" --filter-udp="})
        substitute(args,protocol,exclusions+protocol);
    const wstring base=L"--ipset=\"../lists/ipset-all.txt\"";
    wstring scope=base;
    if(ipset==L"loaded"){
        require(fs::is_regular_file(root/L"lists"/L"ipset-all.txt.backup"),ERROR_FILE_NOT_FOUND);
        scope=L"--ipset=\"../lists/ipset-all.txt.backup\"";
    }else if(ipset==L"none")scope=L"--ipset-ip=203.0.113.113/32";
    else if(ipset==L"any")scope.clear();
    else require(ipset==L"package");
    if(!lists.text[2].empty() && ipset!=L"any")scope+=L" --ipset=../../active-ips.lst";
    substitute(args,base,scope);
    // Cygwin mounts a folder named bin as /usr/bin. Resolve siblings as Windows paths.
    substitute(args,L"\"../lists/",L"\""+(root/L"lists").wstring()+L"\\");
    substitute(args,L"\"../lua/",L"\""+(root/L"lua").wstring()+L"\\");
    substitute(args,L"\"../lua\\",L"\""+(root/L"lua").wstring()+L"\\");
    substitute(args,L"\"./",L"\""+(root/L"bin").wstring()+L"\\");
    for(auto name:list_files)
        substitute(args,L"=../../"+wstring(name),L"=\""+(root.parent_path()/name).wstring()+L"\"");
    require(args.find(L'%')==wstring::npos && args.size()<30000);
    return args;
}
