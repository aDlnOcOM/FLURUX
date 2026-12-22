#pragma once
// A diagnostic lease can run only one of the fixed compatibility profiles at a time.
// No caller-supplied executable, Lua, file path or free-form arguments.
inline int benchmark(const fs::path& dir,Signals& signals,const wstring& nonce,
                     const RouteLists& lists,const wchar_t* const* adaptive=nullptr,bool paired=false){
    auto prefix=L"Local\\FLURUX-"+nonce;
    Handle request(OpenEventW(SYNCHRONIZE,FALSE,(prefix+L"-request").c_str()));
    Handle quit(OpenEventW(SYNCHRONIZE,FALSE,(prefix+L"-quit").c_str()));
    Handle done(OpenEventW(EVENT_MODIFY_STATE,FALSE,(prefix+L"-done").c_str()));
    Handle mem(OpenFileMappingW(FILE_MAP_READ|FILE_MAP_WRITE,FALSE,(prefix+L"-slot").c_str()));
    require(request.h && quit.h && done.h && mem.h,ERROR_INVALID_HANDLE);
    auto slot=static_cast<volatile LONG*>(MapViewOfFile(mem.h,FILE_MAP_READ|FILE_MAP_WRITE,0,0,64));
    require(slot!=nullptr,ERROR_INVALID_HANDLE);
    struct View {const volatile void* p;~View(){UnmapViewOfFile(const_cast<const void*>(p));}} view{slot};
    const wchar_t* methods[]={L"split",L"disorder",L"quic",L"disorder_quic"};
    const wchar_t* families[]={L"both",L"ipv4",L"ipv6"};
    const wchar_t* ports[]={L"443",L"8443",L"9443",L"443,8443",L"443,8443,9443"};
    HANDLE waits[]={signals.parent.h,quit.h,request.h};
    for(;;){
        DWORD event=WaitForMultipleObjects(3,waits,FALSE,INFINITE);
        if(event==WAIT_OBJECT_0 || event==WAIT_OBJECT_0+1)return 0;
        require(event==WAIT_OBJECT_0+2);
        DWORD rc=0;
        bool exited=false;
        try {
            LONG index=InterlockedCompareExchange(slot,0,0);
            if(adaptive){
                const wstring code=flurux_code(adaptive[0],index,paired);
                const wstring repeats=adaptive[4];
                rc=zapret(dir,signals,code,lists,adaptive[1],adaptive[2],adaptive[3],L"package",
                          repeats==L"0"?L"":repeats,slot+2,&exited);
            }else if(index==60){
                auto data=reinterpret_cast<const volatile BYTE*>(slot)+8;
                wstring id;
                for(size_t i=0;i<49 && data[i];++i)id.push_back(data[i]);
                unsigned game=data[49],youtube=data[50],family=data[51];
                unsigned list=data[52];
                require(id.size()<=48 && game<4 && youtube<4 && family<3 && list<4);
                const wchar_t* sets[]={L"package",L"none",L"loaded",L"any"};
                const wchar_t* games[]={L"off",L"tcp",L"udp",L"both"};
                const wchar_t* ws[]={L"ws-disorder",L"ws-disorder2",L"ws-fake",L"disabled"};
                rc=zapret(dir,signals,L"fs-"+id,lists,games[game],ws[youtube],families[family],sets[list],L"",nullptr,&exited);
            }else{
                require(index>=0 && index<60);
                auto scope=ports[index%5];
                rc=zapret(dir,signals,methods[index/15],lists,scope,scope,families[(index/5)%3],L"package",L"",nullptr,&exited);
            }
        }catch(DWORD code){rc=code?code:ERROR_INVALID_DATA;}
        catch(const fs::filesystem_error& e){rc=e.code().value()?e.code().value():ERROR_INVALID_DATA;}
        catch(...){rc=ERROR_INVALID_DATA;}
        // Reuse the consumed command word only after the run. Distinguish exit 0 from no exit.
        InterlockedExchange(slot,exited?-1:-2);
        InterlockedExchange(slot+1,static_cast<LONG>(rc));
        engine_checked(SetEvent(done.h));
    }
}
