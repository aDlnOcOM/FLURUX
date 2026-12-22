#pragma once
#include <wintrust.h>
#include <softpub.h>
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")

// A dual-signed driver may have an ordinary publisher signature at index zero.
// Ask the Windows driver policy provider about each embedded signature separately.
inline bool trusted_driver(const std::filesystem::path& path) {
    SYSTEM_INFO native{};
    GetNativeSystemInfo(&native);
    if(native.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_AMD64) return false;
    WINTRUST_FILE_INFO file{};
    file.cbStruct=sizeof(file);
    file.pcwszFilePath=path.c_str();
    DWORD count=1;
    for(DWORD index=0;index<count;++index) {
        GUID policy=DRIVER_ACTION_VERIFY;
        DRIVER_VER_INFO driver{};
        driver.cbStruct=sizeof(driver);
        WINTRUST_SIGNATURE_SETTINGS signature{};
        signature.cbStruct=sizeof(signature);
        signature.dwIndex=index;
        signature.dwFlags=WSS_VERIFY_SPECIFIC | (index==0 ? WSS_GET_SECONDARY_SIG_COUNT : 0);
        WINTRUST_DATA data{};
        data.cbStruct=sizeof(data);
        data.dwUIChoice=WTD_UI_NONE;
        data.fdwRevocationChecks=WTD_REVOKE_NONE;
        data.dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL;
        data.dwUnionChoice=WTD_CHOICE_FILE;
        data.pFile=&file;
        data.pPolicyCallbackData=&driver;
        data.pSignatureSettings=&signature;
        data.dwStateAction=WTD_STATEACTION_VERIFY;
        const LONG result=WinVerifyTrust(nullptr,&policy,&data);
        if(index==0 && signature.cSecondarySigs<=8) count=1+signature.cSecondarySigs;
        data.dwStateAction=WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr,&policy,&data);
        if(driver.pcSignerCertContext) CertFreeCertificateContext(driver.pcSignerCertContext);
        if(result==ERROR_SUCCESS) return true;
    }
    return false;
}
