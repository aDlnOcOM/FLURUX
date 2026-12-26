// Separate from the persistent VPN policy. Static blocks live until explicit
// release or BFE shutdown. Only the active guard session owns exceptions.
namespace tor_lock {
static constexpr GUID key={0x7addd321,0x4daa,0x42cc,{0xa1,0x08,0x93,0x44,0x8b,0xab,0xae,0xbc}};

GUID id(unsigned layer,unsigned slot){
    auto result=key;
    result.Data1+=1+layer*8+slot;
    return result;
}
void rule(HANDLE engine,unsigned layer,unsigned slot,FWPM_FILTER_CONDITION0* match=nullptr){
    FWPM_FILTER0 f{};
    f.filterKey=id(layer,slot);
    f.layerKey=*layers[layer];
    f.subLayerKey=key;
    f.displayData.name=const_cast<wchar_t*>(L"FLURUX TOR");
    f.action.type=slot?FWP_ACTION_PERMIT:FWP_ACTION_BLOCK;
    UINT64 rank=slot+1;
    f.weight.type=FWP_UINT64;
    f.weight.uint64=&rank;
    f.numFilterConditions=match?1:0;
    f.filterCondition=match;
    checked(FwpmFilterAdd0(engine,&f,nullptr,nullptr));
}
void unlock(){
    PolicyMutex mutex;
    Engine engine(false);
    Transaction tx(engine.h);
    for(unsigned layer=0;layer<2;++layer){
        for(unsigned slot=0;slot<2;++slot){
            auto filter=id(layer,slot);
            auto rc=FwpmFilterDeleteByKey0(engine.h,&filter);
            if(rc!=FWP_E_FILTER_NOT_FOUND)checked(rc);
        }
    }
    auto rc=FwpmSubLayerDeleteByKey0(engine.h,&key);
    if(rc!=FWP_E_SUBLAYER_NOT_FOUND)checked(rc);
    tx.commit();
}
struct App {
    FWP_BYTE_BLOB* blob=nullptr;
    ~App(){if(blob)FwpmFreeMemory0(reinterpret_cast<void**>(&blob));}
    void load(const fs::path& exe,const wchar_t* name,const char* hash){
        require(exe.is_absolute() && exe.filename()==name && exe.lexically_normal()==exe);
        secure(exe.parent_path());
        secure(exe);
        require(sha(exe)==hash,ERROR_CRC);
        checked(FwpmGetAppIdFromFileName0(exe.c_str(),&blob));
    }
};
void run(Signals& signals,const fs::path& tor,const fs::path& engine,bool bridge){
    PolicyMutex mutex;
    App apps[3];
    apps[0].load(tor,L"tor.exe","da22856f95ee24f8ace4ad1ab04acbd818fd6c3042bc3cf8f1d7cc3fa3edcb2b");
    apps[1].load(engine,L"sing-box.exe","8f30682ee198855440d2a7fe070d5d3653793b2d01bb8c85eea88f93bbe7c8b9");
    if(bridge)apps[2].load(tor.parent_path()/L"pluggable_transports"/L"lyrebird.exe",
        L"lyrebird.exe","9339fb4b7a41fab806e6a7961dc15afed29b8931291c4d2b756db74c471438ac");
    Engine base(false),dynamic(true);
    {
        Transaction tx(base.h);
        FWPM_SUBLAYER0 sub{};
        sub.subLayerKey=key;
        sub.displayData.name=const_cast<wchar_t*>(L"FLURUX TOR");
        sub.weight=0x4100;
        // A previous incident requires a deliberate unlock, never replace it.
        checked(FwpmSubLayerAdd0(base.h,&sub,nullptr));
        auto loop=cond(FWPM_CONDITION_FLAGS,FWP_UINT32);
        loop.matchType=FWP_MATCH_FLAGS_ALL_SET;
        loop.conditionValue.uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
        for(unsigned i=0;i<2;++i){
            rule(base.h,i,0);
            rule(base.h,i,1,&loop);
        }
        tx.commit();
    }
    {
        Transaction tx(dynamic.h);
        for(unsigned j=0;j<3;++j){
            if(!apps[j].blob)continue;
            auto app=cond(FWPM_CONDITION_ALE_APP_ID,FWP_BYTE_BLOB_TYPE);
            app.conditionValue.byteBlob=apps[j].blob;
            for(unsigned i=0;i<2;++i)rule(dynamic.h,i,2+j,&app);
        }
        tx.commit();
    }
    require(SetEvent(signals.ready.h)!=FALSE);
    HANDLE waits[]={signals.parent.h,signals.stop.h};
    UINT64 active=0;
    for(;;){
        auto state=WaitForMultipleObjects(2,waits,FALSE,80);
        if(state==WAIT_OBJECT_0 || state==WAIT_OBJECT_0+1)return;
        require(state==WAIT_TIMEOUT);
        NET_LUID luid{};
        auto rc=ConvertInterfaceAliasToLuid(L"FLURUX-Tor",&luid);
        if(active){
            require(rc==NO_ERROR && active==luid.Value,ERROR_DEVICE_NOT_CONNECTED);
        }else if(rc==NO_ERROR && luid.Value){
            Transaction tx(dynamic.h);
            auto tunnel=cond(FWPM_CONDITION_IP_LOCAL_INTERFACE,FWP_UINT64);
            tunnel.conditionValue.uint64=&luid.Value;
            for(unsigned i=0;i<2;++i)rule(dynamic.h,i,5,&tunnel);
            tx.commit();
            active=luid.Value;
        }
    }
}
} // namespace tor_lock
