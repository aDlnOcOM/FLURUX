// Build with MSVC x64. This broker has no configurable executable, script or command line.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <shlobj.h>
#include <sddl.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <fwpmu.h>
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <set>
#include <string>
#include <vector>
#include <cwctype>
#include <iostream>
#include "hashes.h"
#include "helper_rights.h"
#include "engine_metrics.h"
#include "driver_check.h"

namespace fs=std::filesystem;
using std::wstring;
void require(bool ok, DWORD code=ERROR_INVALID_DATA) { if(!ok) throw code; }
void checked(DWORD result) { if(result) throw result; }

struct Handle {
    HANDLE h=nullptr;
    explicit Handle(HANDLE v=nullptr):h(v){}
    ~Handle(){ if(h && h!=INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&)=delete;
};
fs::path installed() {
    PWSTR out=nullptr;
    require(SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&out)));
    fs::path dir(out); CoTaskMemFree(out); return dir/L"FLURUX"/L"Security";
}
bool trusted_sid(PSID sid) {
    LPWSTR str=nullptr;
    require(ConvertSidToStringSidW(sid,&str)!=FALSE);
    wstring val(str); LocalFree(str);
    return val==L"S-1-5-18" || val==L"S-1-5-32-544" ||
        val==L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
}
void secure(const fs::path& path) {
    auto flags=GetFileAttributesW(path.c_str());
    require(flags!=INVALID_FILE_ATTRIBUTES && !(flags&FILE_ATTRIBUTE_REPARSE_POINT));
    PSECURITY_DESCRIPTOR descriptor=nullptr; PSID owner=nullptr; PACL acl=nullptr;
    checked(GetNamedSecurityInfoW(path.c_str(),SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        &owner,nullptr,&acl,nullptr,&descriptor));
    bool good=acl && trusted_sid(owner);
    for(unsigned i=0;good && i<acl->AceCount;++i){
        void* opaque=nullptr; require(GetAce(acl,i,&opaque)!=FALSE);
        auto ace=static_cast<ACCESS_ALLOWED_ACE*>(opaque);
        if(ace->Header.AceFlags & INHERIT_ONLY_ACE) continue;
        if(ace->Header.AceType==ACCESS_DENIED_ACE_TYPE) continue;
        if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE){good=false;break;}
        constexpr DWORD writes=GENERIC_ALL|GENERIC_WRITE|WRITE_DAC|WRITE_OWNER|DELETE|
            FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD;
        if((ace->Mask&writes) && !trusted_sid(&ace->SidStart)) good=false;
    }
    LocalFree(descriptor); require(good,ERROR_ACCESS_DENIED);
}
void installed_paths(const fs::path& dir) {
    secure(dir.parent_path().parent_path()); secure(dir.parent_path()); secure(dir);
    secure(dir/L"FluruxGuard.exe");
    wchar_t here[32768]{};
    require(GetModuleFileNameW(nullptr,here,32768)>0 && fs::equivalent(here,dir/L"FluruxGuard.exe"));
}
std::string sha(const fs::path& path){
    std::ifstream stream(path,std::ios::binary);require(stream.good());
    BCRYPT_ALG_HANDLE algorithm=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;
    require(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)==0);
    require(BCryptCreateHash(algorithm,&hash,nullptr,0,nullptr,0,0)==0);
    std::array<char,65536> chunk{};
    while(stream){ stream.read(chunk.data(),chunk.size());
        require(BCryptHashData(hash,reinterpret_cast<PUCHAR>(chunk.data()),static_cast<ULONG>(stream.gcount()),0)==0); }
    require(stream.eof());
    unsigned char digest[32]{};require(BCryptFinishHash(hash,digest,sizeof(digest),0)==0);
    BCryptDestroyHash(hash);BCryptCloseAlgorithmProvider(algorithm,0);
    std::string result;for(auto c:digest){const char* hex="0123456789abcdef";result+=hex[c>>4];result+=hex[c&15];}
    return result;
}
// Read a fixed-size native header. Do not map executable code into the broker.
void verify_windows_engine(const fs::path& dir){
    for(const auto name : {L"winws2.exe",L"WinDivert.dll",L"cygwin1.dll",L"WinDivert64.sys"}){
        const auto path=dir/name;
        require(fs::is_regular_file(path),ERROR_FILE_NOT_FOUND);
        const auto size=fs::file_size(path);
        std::ifstream input(path,std::ios::binary);
        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS64 nt{};
        require(input.read(reinterpret_cast<char*>(&dos),sizeof(dos)).good() &&
                dos.e_magic==IMAGE_DOS_SIGNATURE && dos.e_lfanew>=static_cast<LONG>(sizeof(dos)) &&
                static_cast<uint64_t>(dos.e_lfanew)+sizeof(nt)<=size,ERROR_BAD_EXE_FORMAT);
        input.seekg(dos.e_lfanew);
        require(input.read(reinterpret_cast<char*>(&nt),sizeof(nt)).good() && nt.Signature==IMAGE_NT_SIGNATURE &&
                nt.FileHeader.Machine==IMAGE_FILE_MACHINE_AMD64 && nt.FileHeader.SizeOfOptionalHeader==sizeof(nt.OptionalHeader) &&
                nt.OptionalHeader.Magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                nt.FileHeader.NumberOfSections && nt.FileHeader.NumberOfSections<=96 &&
                nt.OptionalHeader.SizeOfHeaders<=size &&
                static_cast<uint64_t>(dos.e_lfanew)+sizeof(nt)+nt.FileHeader.NumberOfSections*sizeof(IMAGE_SECTION_HEADER)
                    <=nt.OptionalHeader.SizeOfHeaders,ERROR_BAD_EXE_FORMAT);
    }
    require(trusted_driver(dir/L"WinDivert64.sys"),ERROR_INVALID_IMAGE_HASH);
}
void verify_engine(const fs::path& dir,bool check_acl){
    std::set<fs::path> expected{L"lua",L"files"};
    for(const auto& file:files){
        fs::path key=fs::path(file.first).make_preferred();
        expected.insert(key);require(sha(dir/key)==file.second,ERROR_CRC);
    }
    if(check_acl)secure(dir);
    for(auto const& item:fs::recursive_directory_iterator(dir)){
        require(expected.erase(item.path().lexically_relative(dir))==1);
        require(!(GetFileAttributesW(item.path().c_str())&FILE_ATTRIBUTE_REPARSE_POINT));
        if(check_acl)secure(item.path());
    }
    require(expected.empty());
    verify_windows_engine(dir);
}
bool domains_ok(const wstring& csv){
    if(csv.empty() || csv.size()>12000)return false;
    size_t domain=0,label=0;
    for(size_t i=0;i<=csv.size();++i){
        wchar_t c=i==csv.size()?L',':csv[i];
        if(c==L',' || c==L'.'){
            if(!label || label>63 || csv[i-1]==L'-')return false;
            label=0;
            if(c==L','){if(domain>253)return false;domain=0;}else ++domain;
        }else{
            if(!(c>=L'a' && c<=L'z') && !(c>=L'0' && c<=L'9') && !(c==L'-' && label))return false;
            ++label;++domain;
        }
    }
    return true;
}
#include "engine_setup.h"
#include "route_lists.h"
#include "flowseal.h"
#include "task_profiles.h"
#include "game_chat.h"
#include "flurux.h"
struct Signals{
    Handle parent,stop,ready;
    Signals(const wstring& pid,const wstring& nonce){
        require(pid.size()>0 && pid.size()<=10 && pid.find_first_not_of(L"0123456789")==wstring::npos);
        require(nonce.size()==32 && nonce.find_first_not_of(L"0123456789abcdef")==wstring::npos);
        auto id=std::stoull(pid);require(id>0 && id<=MAXDWORD);
        parent.h=OpenProcess(SYNCHRONIZE,FALSE,static_cast<DWORD>(id));
        auto prefix=L"Local\\FLURUX-"+nonce;
        stop.h=OpenEventW(SYNCHRONIZE,FALSE,(prefix+L"-stop").c_str());
        ready.h=OpenEventW(EVENT_MODIFY_STATE,FALSE,(prefix+L"-ready").c_str());
        require(parent.h && stop.h && ready.h,ERROR_INVALID_HANDLE);
    }
};
// Only adjust existing Fake actions in authenticated templates. Other actions retain their options.
void fake_repeats(wstring& line, const wstring& count){
    require(count.size()==1 && count[0]>=L'1' && count[0]<=L'8');
    const wstring action=L"--lua-desync=fake", option=L":repeats=";
    bool matched=false;
    for(size_t i=0;i<line.size();){
        if(iswspace(line[i])){++i;continue;}
        size_t end=i;
        bool quoted=false;
        for(;end<line.size();++end){
            if(line[end]==L'"')quoted=!quoted;
            if(!quoted && iswspace(line[end]))break;
        }
        auto token=line.substr(i,end-i);
        if(token==action || token.rfind(action+L":",0)==0){
            auto at=token.find(option);
            if(at==wstring::npos)token+=option+count;
            else{
                auto start=at+option.size(), next=token.find(L':',start);
                token.replace(start,next==wstring::npos?wstring::npos:next-start,count);
            }
            line.replace(i,end-i,token);
            end=i+token.size();
            matched=true;
        }
        i=end;
    }
    require(matched,ERROR_NOT_SUPPORTED);
    require(line.size()<32767);
}
int zapret(const fs::path& dir,Signals& signals,const wstring& strategy,const RouteLists& lists,
           const wstring& tcp,const wstring& udp,const wstring& family,const wstring& ipset=L"package",const wstring& repeats=L"",
           volatile LONG* metrics=nullptr,bool* exited=nullptr){
    const auto start=GetTickCount64();
    const bool tasks=strategy.rfind(L"tasks-",0)==0;
    const bool official=strategy.rfind(L"fs-",0)==0;
    const bool chat=strategy==L"chat200";
    const bool flurux=strategy.rfind(L"flx-",0)==0;
    const bool pinned=chat || tasks || flurux;
    require(pinned || official || strategy==L"split" || strategy==L"disorder" || strategy==L"quic" || strategy==L"disorder_quic");
    require(family==L"both" || family==L"ipv4" || family==L"ipv6");
    bool quic=strategy==L"quic" || strategy==L"disorder_quic";
    if(!official && !pinned)require(valid_ports(tcp) && valid_ports(udp) && (!lists.text[0].empty() || !lists.text[2].empty()));
    Handle lock(engine_lock(dir.parent_path()));
    auto release=dir.parent_path()/L"flowseal";
    if(pinned && fs::is_directory(dir.parent_path()/L"flowseal-2.0.0"))
        release=dir.parent_path()/L"flowseal-2.0.0";
    auto previous=release; previous+=L".previous";
    if(!fs::exists(release) && fs::is_directory(previous)){
        verify_flow(previous,true); fs::rename(previous,release);
    }
    const auto inbox=dir.parent_path()/L"flowseal-inbox";
    if(release==dir.parent_path()/L"flowseal" && (pinned || !fs::exists(release)) && fs::is_directory(inbox))
        release=inbox;
    bool modern=fs::is_directory(release);
    require((!official && !pinned) || modern,ERROR_FILE_NOT_FOUND);
    if(pinned || release==inbox)verify_chat_base(release);
    if(modern)verify_flow(release,true);
    else {recover_engine(dir.parent_path()); verify_engine(dir,true);}
    auto cwd=modern?release/L"bin":dir;
    auto exe=cwd/L"winws2.exe";
    ActiveLists active_lists(dir.parent_path(),chat);
    active_lists.write(lists);
    wstring line=L"\""+exe.wstring()+L"\"";
    if(family!=L"both")line+=L" --wf-l3="+family;
    if(chat)line+=L" "+chat_arguments(release,lists,tcp,udp);
    else if(flurux)line+=L" "+flurux_arguments(release,strategy,lists,tcp,udp,metrics!=nullptr);
    else if(tasks)line+=L" "+task_arguments(release,strategy.substr(6),lists,tcp,udp);
    else if(official)line+=L" "+flow_arguments(release,strategy.substr(3),tcp,udp,lists,ipset);
    else {
        wstring exceptions;
        if (!lists.text[1].empty()) exceptions += wstring(L" --hostlist-exclude=../") + list_files[1];
        if (!lists.text[3].empty()) exceptions += wstring(L" --ipset-exclude=../") + list_files[3];
        line+=L" --wf-tcp-out="+tcp+L" --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-antidpi.lua";

        if(quic)line+=L" --wf-udp-out="+udp+L" --blob=quic:@"+(modern?wstring(L"./"):wstring(L"files/"))+L"quic_initial_www_google_com.bin";
        if(modern){
            substitute(line,L"@lua/",L"@../lua/");
            substitute(exceptions,L"=../",L"=../../");
        }
        bool first = true;
        for (size_t index : {0u, 2u}) {
            if (lists.text[index].empty()) continue;
            if (!first) line += L" --new";
            first = false;
            wstring scope = wstring(index == 0 ? L" --hostlist=../" : L" --ipset=../") + list_files[index];
            if(modern)substitute(scope,L"=../",L"=../../");
            scope+=exceptions;
            line+=L" --filter-tcp="+tcp+L" --filter-l7=tls"+scope+L" --out-range=-d10 --payload=tls_client_hello --lua-desync=";
            line+=((strategy==L"disorder" || strategy==L"disorder_quic")?L"multidisorder":L"multisplit");line+=L":pos=1,midsld";
            if(quic)line+=L" --new --filter-udp="+udp+L" --filter-l7=quic"+scope+L" --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=quic:repeats=6";
        }
    }
    if(modern && !official && !pinned){
        for(auto name:list_files)substitute(line,L"=../../"+wstring(name),L"=\""+(release.parent_path()/name).wstring()+L"\"");
        for(auto name:{L"zapret-lib.lua",L"zapret-antidpi.lua"})
            substitute(line,L"@../lua/"+wstring(name),L"@\""+(release/L"lua"/name).wstring()+L"\"");
    }
    if(!repeats.empty())fake_repeats(line,repeats);
    wchar_t win[MAX_PATH]{};require(GetWindowsDirectoryW(win,MAX_PATH)>0);
    // No user-controlled PATH, Lua paths, HOME or CYGWIN settings in the elevated engine.
    wstring env=L"PATH="+wstring(win)+L"\\System32";env.push_back(0);
    env+=L"SystemRoot="+wstring(win);env.push_back(0);env+=L"WINDIR="+wstring(win);env.push_back(0);env.push_back(0);
    Handle job(CreateJobObjectW(nullptr,nullptr));require(job.h!=nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    require(SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&limits,sizeof(limits))!=FALSE);
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);SIZE_T size=0;
    InitializeProcThreadAttributeList(nullptr,1,0,&size);
    std::vector<BYTE> buffer(size);si.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
    require(InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&size)!=FALSE);
    require(UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job.h,sizeof(HANDLE),nullptr,nullptr)!=FALSE);
    PROCESS_INFORMATION pi{};
    BOOL started=CreateProcessW(exe.c_str(),line.data(),nullptr,nullptr,FALSE,
        CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env.data(),cwd.c_str(),&si.StartupInfo,&pi);
    auto error=GetLastError();DeleteProcThreadAttributeList(si.lpAttributeList);require(started!=FALSE,error);
    Handle process(pi.hProcess),thread(pi.hThread);HANDLE waits[]={signals.parent.h,signals.stop.h,process.h};
    DWORD wait=WaitForMultipleObjects(3,waits,FALSE,1200);
    if(wait==WAIT_TIMEOUT){
        sample_engine(process.h,start,metrics);
        require(SetEvent(signals.ready.h)!=FALSE);
        wait=WaitForMultipleObjects(3,waits,FALSE,INFINITE);
        if(metrics && wait==WAIT_OBJECT_0+1)
            sample_engine(process.h,start,metrics+sizeof(EngineSample)/sizeof(LONG));
    }
    if(wait==WAIT_OBJECT_0+2){
        DWORD rc=0;
        if(!GetExitCodeProcess(process.h,&rc))throw GetLastError();
        if(exited){*exited=true;return static_cast<int>(rc);}
        return rc?rc:1;
    }
    require(wait==WAIT_OBJECT_0 || wait==WAIT_OBJECT_0+1);return 0;
}
#include "benchmark.h"
#include "network_lock.h"
#include "tor_lock.h"
int wmain(int argc,wchar_t** argv){
    try{
        if(argc==2 && wstring(argv[1])==L"self-test"){
            LONG slot[16]{1,2};
            sample_engine(GetCurrentProcess(),GetTickCount64(),slot+2);
            sample_engine(GetCurrentProcess(),GetTickCount64(),slot+9);
            require(slot[0]==1 && slot[1]==2 && slot[2]==0x31584c46 && slot[9]==0x31584c46);
            RouteLists empty{};
            auto voice=flurux_arguments(L"base",L"flx-1001001004",empty,L"off",L"off");
            require(voice.find(L"--wf-tcp")==wstring::npos && voice.find(L"--out-range=-d4")!=wstring::npos);
            auto web=flurux_arguments(L"base",L"flx-0110011004",empty,L"443",L"443");
            require(web.find(L"--in-range=x")!=wstring::npos && web.find(L"--payload=quic_initial")!=wstring::npos);
            RouteLists populated{};
            for(auto& text:populated.text)text="example";
            auto profile=[&](LONG id){
                auto code=flurux_code(L"flx-0111111004",id,true);
                return flurux_arguments(L"base",code,populated,L"443",L"443",true);
            };
            // For every ID compare the entire command with the two original scopes.
            for(LONG i=0;i<9;i++){
                const auto pair=profile(i);
                const auto base=profile(flurux_choices[i].base);
                const auto yt=profile(flurux_choices[i].youtube);
                auto boundary=[](const wstring& value){
                    auto pos=value.find(L"--hostlist-domains=discord.com");
                    require(pos!=wstring::npos);
                    return pos;
                };
                require(pair==yt.substr(0,boundary(yt))+base.substr(boundary(base)));
            }
            for(auto id:{-1,3,9,99}){
                bool rejected=false;
                try{flurux_code(L"flx-0110011004",id,id!=3);}catch(DWORD){rejected=true;}
                require(rejected);
            }
            for(auto code:{L"flx-0100011004",L"flx-0010011004",L"flx-1110011004",L"flx-0"}){
                bool rejected=false;
                try{flurux_code(code,4,true);}catch(DWORD){rejected=true;}
                require(rejected);
            }
            for(auto code:{L"flx-0110010004",L"flx-0110011011",L"flx-3110011004",L"flx-0110011004 --new"}){
                bool rejected=false;
                try{flurux_arguments(L"base",code,empty,L"443",L"443");}catch(DWORD){rejected=true;}
                require(rejected);
            }
            wstring sample=L"tool --lua-desync=fake:blob=a:repeats=12:payload=all --lua-desync=fake:blob=b --lua-desync=fakedsplit";
            fake_repeats(sample,L"3");
            require(sample==L"tool --lua-desync=fake:blob=a:repeats=3:payload=all --lua-desync=fake:blob=b:repeats=3 --lua-desync=fakedsplit");
            require(domains_ok(L"example.org,xn--e1afmkfd.xn--p1ai") && !domains_ok(L"-bad") && !domains_ok(L"a,b.") && !domains_ok(L"a --x"));
            return 0;
        }
        if(argc==3 && wstring(argv[1])==L"verify-files"){verify_engine(fs::absolute(argv[2]),false);return 0;}
        if(argc==3 && wstring(argv[1])==L"verify-flow"){verify_flow(fs::absolute(argv[2]),false);return 0;}
        if(argc==3 && wstring(argv[1])==L"verify-base200"){
            const auto root=fs::absolute(argv[2]);
            verify_chat_base(root);verify_flow(root,false);return 0;
        }
        // Read-only validation above must work inside the unprivileged client.
        // Never enter the engine lease or touch the firewall with a filtered token.
        if (const auto status = flurux::helper_rights()) return static_cast<int>(status);
        auto dir=installed();installed_paths(dir);
        if(argc==2 && wstring(argv[1])==L"tor-unlock"){tor_lock::unlock();return 0;}
        if(argc==2 && wstring(argv[1])==L"unlock"){unlock_network();return 0;}
        if(argc==3 && wstring(argv[1])==L"install-engine"){manage_engine(dir,argv[2],false);return 0;}
        if(argc==2 && wstring(argv[1])==L"remove-engine"){manage_engine(dir,L"",true);return 0;}
        require(argc>=4);Signals signals(argv[2],argv[3]);
        if(argc==7 && wstring(argv[1])==L"tor-lock"){
            require(wstring(argv[6])==L"0" || wstring(argv[6])==L"1");
            tor_lock::run(signals,argv[4],argv[5],wstring(argv[6])==L"1");
            return 0;
        }
        if(argc==5 && wstring(argv[1])==L"benchmark")return benchmark(dir/L"engine",signals,argv[3],read_lists(argv[4],true));
        if(argc==10 && (wstring(argv[1])==L"adaptive" || wstring(argv[1])==L"adaptive-v2"))
            return benchmark(dir/L"engine",signals,argv[3],read_lists(argv[4],true),argv+5,wstring(argv[1])==L"adaptive-v2");
        if((argc>=9 && argc<=11) && wstring(argv[1])==L"zapret"){
            const wstring mode=argv[4];
            return zapret(dir/L"engine",signals,mode,read_lists(argv[5],mode.rfind(L"fs-",0)==0 ||
                mode.rfind(L"tasks-",0)==0 || mode.rfind(L"flx-",0)==0 || mode==L"chat200",mode==L"chat200"),argv[6],argv[7],argv[8],argc>=10?argv[9]:L"package",argc==11?argv[10]:L"");
        }
        if(argc==8 && wstring(argv[1])==L"lock"){network_lock(signals,argv[4],argv[5],argv[6],argv[7]);return 0;}
        return ERROR_INVALID_PARAMETER;
    }catch(const fs::filesystem_error& e){return e.code().value()?e.code().value():ERROR_INVALID_DATA;}
    catch(DWORD rc){return static_cast<int>(rc?rc:ERROR_INVALID_DATA);}
    catch(...){return ERROR_INVALID_DATA;}
}
