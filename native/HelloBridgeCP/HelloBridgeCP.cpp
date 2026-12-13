#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincred.h>
#include <credentialprovider.h>
#include <propsys.h>
#include <propkey.h>
#include <ntsecapi.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <new>
#include <string>
#include <atomic>
#include <fstream>
#include <mutex>
#include <thread>

#include "Guid.h"
#include "PipeClient.h"

static void LogCP(const char* msg) {
    try {
        std::ofstream f("C:\\ProgramData\\HelloBridge\\cp.log", std::ios::app);
        if (f.is_open()) {
            f << "[" << GetTickCount64() << "] " << msg << "\n";
        }
    } catch (...) {}
}

#pragma comment(lib, "credui.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

static HINSTANCE g_hInst = nullptr;
static std::atomic<long> g_cRef(0);

enum FIELD_ID {
    FID_TITLE = 0,
    FID_STATUS = 1,
    FID_RETRY_LINK = 2,
    FID_NUM_FIELDS = 3
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[] = {
    { FID_TITLE,      CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"HelloBridge"), GUID_NULL },
    { FID_STATUS,     CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"Status"),      GUID_NULL },
    { FID_RETRY_LINK, CPFT_COMMAND_LINK,  const_cast<LPWSTR>(L"Wake Phone Again"), GUID_NULL },
};

static HRESULT AllocCoTaskStr(const wchar_t* src, PWSTR* ppwz) {
    if (!ppwz) return E_POINTER;
    if (!src) src = L"";
    size_t len = wcslen(src) + 1;
    PWSTR dst = (PWSTR)CoTaskMemAlloc(len * sizeof(wchar_t));
    if (!dst) return E_OUTOFMEMORY;
    wcscpy_s(dst, len, src);
    *ppwz = dst;
    return S_OK;
}

static HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage) {
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status != 0) return HRESULT_FROM_NT(status);

    LSA_STRING pkgName;
    const char* name = "Negotiate";
    pkgName.Buffer = const_cast<PCHAR>(name);
    pkgName.Length = (USHORT)strlen(name);
    pkgName.MaximumLength = pkgName.Length;

    status = LsaLookupAuthenticationPackage(hLsa, &pkgName, pulAuthPackage);
    LsaDeregisterLogonProcess(hLsa);
    return (status == 0) ? S_OK : HRESULT_FROM_NT(status);
}

static HRESULT PackKerbUnlockLogon(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO /*cpus*/,
    const std::wstring& qualifiedUser,
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& password,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs)
{
    ULONG authPkg = 0;
    HRESULT hr = RetrieveNegotiateAuthPackage(&authPkg);
    if (FAILED(hr)) return hr;

    // Prefer Windows' official qualified username (works for MicrosoftAccount & LocalAccount!)
    std::wstring fullUser = qualifiedUser;
    if (fullUser.empty()) {
        if (!domain.empty() && domain != L".") {
            fullUser = domain + L"\\" + username;
        } else {
            wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1] = {};
            DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
            if (GetComputerNameW(comp, &compLen) && compLen > 0) {
                fullUser = std::wstring(comp) + L"\\" + username;
            } else {
                fullUser = username;
            }
        }
    }

    DWORD packedSize = 0;
    CredPackAuthenticationBufferW(
        0,
        const_cast<LPWSTR>(fullUser.c_str()),
        const_cast<LPWSTR>(password.c_str()),
        nullptr,
        &packedSize
    );
    if (packedSize == 0) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    BYTE* buf = (BYTE*)CoTaskMemAlloc(packedSize);
    if (!buf) return E_OUTOFMEMORY;

    if (!CredPackAuthenticationBufferW(
            0,
            const_cast<LPWSTR>(fullUser.c_str()),
            const_cast<LPWSTR>(password.c_str()),
            buf,
            &packedSize)) {
        DWORD err = GetLastError();
        CoTaskMemFree(buf);
        return HRESULT_FROM_WIN32(err);
    }

    pcpcs->ulAuthenticationPackage = authPkg;
    pcpcs->clsidCredentialProvider = CLSID_HelloBridgeCP;
    pcpcs->cbSerialization = packedSize;
    pcpcs->rgbSerialization = buf;
    return S_OK;
}

class CHelloBridgeCredential final : public ICredentialProviderCredential2 {
public:
    CHelloBridgeCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, const std::wstring& sid, const std::wstring& qualifiedUser)
        : cRef_(1), cpus_(cpus), userSid_(sid), qualifiedUser_(qualifiedUser), createdTick_(GetTickCount64()) {
        g_cRef++;
    }

    ~CHelloBridgeCredential() {
        StopWorker();
        ClearSecret();
        if (pEvents_) pEvents_->Release();
        if (pProvEvents_) pProvEvents_->Release();
        g_cRef--;
    }

    void SetProviderEvents(ICredentialProviderEvents* pEv, UINT_PTR adviseCtx) {
        std::lock_guard<std::mutex> lk(mu_);
        if (pProvEvents_) pProvEvents_->Release();
        pProvEvents_ = pEv;
        if (pProvEvents_) pProvEvents_->AddRef();
        adviseCtx_ = adviseCtx;
    }

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential ||
            riid == IID_ICredentialProviderCredential2) {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&cRef_); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG c = InterlockedDecrement(&cRef_);
        if (c == 0) delete this;
        return c;
    }

    bool HasCredentialReady() {
        std::lock_guard<std::mutex> lk(mu_);
        return hasCred_;
    }

    void StartAutoWakeIfNeeded() {
        // Fire auto-wake AT MOST ONCE per lock-screen session (prevents infinite popup loops).
        // User can always click "Wake Phone Again" to manually re-trigger.
        bool expected = false;
        if (autoWakeTriggered_.compare_exchange_strong(expected, true)) {
            if (!workerRunning_.load() && !HasCredentialReady()) {
                StartWakeWorker(false);
            }
        }
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override {
        LogCP("Cred::Advise");
        std::lock_guard<std::mutex> lk(mu_);
        if (pEvents_) pEvents_->Release();
        pEvents_ = pcpce;
        if (pEvents_) pEvents_->AddRef();
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        std::lock_guard<std::mutex> lk(mu_);
        if (pEvents_) {
            pEvents_->Release();
            pEvents_ = nullptr;
        }
        return S_OK;
    }

    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        ULONGLONG elapsed = GetTickCount64() - createdTick_;
        int count = ++selectCount_;
        LogCP(("Cred::SetSelected count=" + std::to_string(count) + " elapsedMs=" + std::to_string(elapsed) + " ready=" + std::to_string(HasCredentialReady())).c_str());
        if (pbAutoLogon) *pbAutoLogon = HasCredentialReady() ? TRUE : FALSE;

        // Windows 10/11 LogonUI fires an initial SetSelected #1 (~16ms after creation) behind the
        // Lock Screen wallpaper curtain right when Win+L is pressed. Skip that pre-load call and
        // only wake the phone on SetSelected #2+ (when the user presses a key to lift the wallpaper)!
        if (cpus_ == CPUS_CREDUI || count >= 2 || elapsed >= 1500) {
            StartAutoWakeIfNeeded();
        }
        return S_OK;
    }

    IFACEMETHODIMP SetDeselected() override {
        if (cpus_ == CPUS_CREDUI) {
            StopWorker();
        }
        return S_OK;
    }

    IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                 CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override {
        if (!pcpfs || !pcpfis) return E_POINTER;
        *pcpfis = CPFIS_NONE;
        switch (dwFieldID) {
            case FID_TITLE:
            case FID_STATUS:
            case FID_RETRY_LINK:
                *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
                return S_OK;
            default:
                return E_INVALIDARG;
        }
    }

    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) override {
        std::lock_guard<std::mutex> lk(mu_);
        switch (dwFieldID) {
            case FID_TITLE:      return AllocCoTaskStr(L"HelloBridge Phone Face/Touch", ppwsz);
            case FID_STATUS:     return AllocCoTaskStr(statusText_.c_str(), ppwsz);
            case FID_RETRY_LINK: return AllocCoTaskStr(L"Wake Phone Again", ppwsz);
            default:             return E_INVALIDARG;
        }
    }

    IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP* phbmp) override {
        if (phbmp) *phbmp = nullptr;
        return E_NOTIMPL;
    }

    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, PCWSTR) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override {
        if (dwFieldID == FID_RETRY_LINK) {
            StartWakeWorker(true);
            return S_OK;
        }
        return E_INVALIDARG;
    }

    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override
    {
        if (!pcpgsr || !pcpcs) return E_POINTER;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

        std::lock_guard<std::mutex> lk(mu_);
        if (!hasCred_) {
            if (ppwszOptionalStatusText) {
                AllocCoTaskStr(statusText_.c_str(), ppwszOptionalStatusText);
            }
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
            return S_OK;
        }

        HRESULT hr = PackKerbUnlockLogon(cpus_, qualifiedUser_, domain_, username_, password_, pcpcs);
        ClearSecret();
        LogCP(("GetSerialization hr=" + std::to_string((long)hr)).c_str());
        if (SUCCEEDED(hr)) {
            *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        }
        return hr;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus, PWSTR* ppwszOptionalStatusText,
                                CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {
        char buf[128];
        sprintf_s(buf, "ReportResult status=0x%08X substatus=0x%08X", (unsigned)ntsStatus, (unsigned)ntsSubstatus);
        LogCP(buf);
        if (ppwszOptionalStatusText) {
            if (ntsStatus != 0) {
                AllocCoTaskStr(L"登录失败：微软账号请确认录入的是微软账户密码（不是PIN码）", ppwszOptionalStatusText);
            } else {
                *ppwszOptionalStatusText = nullptr;
            }
        }
        if (pcpsiOptionalStatusIcon) {
            *pcpsiOptionalStatusIcon = (ntsStatus != 0) ? CPSI_ERROR : CPSI_NONE;
        }
        return S_OK;
    }

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(PWSTR* pSid) override {
        if (userSid_.empty()) return AllocCoTaskStr(L"", pSid);
        return AllocCoTaskStr(userSid_.c_str(), pSid);
    }

private:
    void ClearSecret() {
        hasCred_ = false;
        if (!password_.empty()) {
            SecureZeroMemory(&password_[0], password_.size() * sizeof(wchar_t));
            password_.clear();
        }
        domain_.clear();
        username_.clear();
    }

    void UpdateStatusUI(const std::wstring& text) {
        ICredentialProviderCredentialEvents* ev = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu_);
            statusText_ = text;
            ev = pEvents_;
            if (ev) ev->AddRef();
        }
        if (ev) {
            ev->SetFieldString(this, FID_STATUS, text.c_str());
            ev->Release();
        }
    }

    void StopWorker() {
        stopFlag_ = true;
        if (worker_.joinable()) {
            worker_.join();
        }
        workerRunning_ = false;
    }

    void StartWakeWorker(bool forceRestart = true) {
        if (!forceRestart && workerRunning_.load()) {
            return;
        }
        StopWorker();
        stopFlag_ = false;
        workerRunning_ = true;
        UpdateStatusUI(L"正在通过蓝牙唤醒手机进行刷脸 / 指纹验证...");

        AddRef();
        worker_ = std::thread([this]() {
            HelloBridgePipeClient pipe;
            std::string sessId = "cp-" + std::to_string(GetTickCount64());
            PipeUnlockResult res;
            std::string startReq = "{\"cmd\":\"start_unlock_session\",\"session_id\":\"" + sessId + "\",\"timeout_ms\":60000}";

            // At boot, HelloBridgeService may take 1~5 seconds to start; retry pipe connection cleanly.
            bool started = false;
            for (int attempt = 0; attempt < 50 && !stopFlag_; ++attempt) {
                if (pipe.SendAndRecv(startReq, res)) {
                    started = true;
                    break;
                }
                Sleep(200);
            }
            if (!started) {
                LogCP("StartWakeWorker: failed to connect to HelloBridgeService pipe");
                UpdateStatusUI(L"未连接到 HelloBridgeService，可使用密码登录或点击重试。");
                workerRunning_ = false;
                Release();
                return;
            }
            LogCP(("StartWakeWorker: StartUnlockSession status=" + res.status).c_str());
            if (res.status == "not_configured") {
                UpdateStatusUI(L"尚未配对手机，请登录后打开 HelloBridge 扫码配对。");
                workerRunning_ = false;
                Release();
                return;
            }

            for (int i = 0; i < 400 && !stopFlag_; ++i) {
                Sleep(150);
                if (stopFlag_) break;
                PipeUnlockResult pollRes;
                std::string pollReq = "{\"cmd\":\"poll_unlock_result\",\"session_id\":\"" + sessId + "\"}";
                if (!pipe.SendAndRecv(pollReq, pollRes)) {
                    UpdateStatusUI(L"与后台服务连接中断，请点击重试。");
                    break;
                }
                if (pollRes.status == "waiting") {
                    continue;
                } else if (pollRes.status == "unlocked") {
                    ICredentialProviderCredentialEvents* ev = nullptr;
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        domain_ = pollRes.domain;
                        username_ = pollRes.username;
                        password_ = pollRes.password;
                        hasCred_ = true;
                        statusText_ = L"手机验证通过，正在自动登录...";
                        ev = pEvents_;
                        if (ev) ev->AddRef();
                    }
                    if (ev) {
                        ev->SetFieldString(this, FID_STATUS, L"手机验证通过，正在自动登录...");
                        ev->Release();
                    }
                    ICredentialProviderEvents* provEv = nullptr;
                    UINT_PTR ctx = 0;
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        provEv = pProvEvents_;
                        if (provEv) provEv->AddRef();
                        ctx = adviseCtx_;
                    }
                    if (provEv) {
                        provEv->CredentialsChanged(ctx);
                        provEv->Release();
                    }
                    break;
                } else {
                    UpdateStatusUI(Utf8ToWide(pollRes.message.empty() ? "验证已取消，请点击重试。" : pollRes.message));
                    break;
                }
            }
            workerRunning_ = false;
            Release();
        });
    }

    LONG cRef_;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus_;
    std::wstring userSid_;
    std::wstring qualifiedUser_;
    ULONGLONG createdTick_ = 0;
    std::atomic<int> selectCount_{0};
    std::mutex mu_;
    std::wstring statusText_ = L"正在准备通过手机刷脸 / 指纹解锁...";
    ICredentialProviderCredentialEvents* pEvents_ = nullptr;
    ICredentialProviderEvents* pProvEvents_ = nullptr;
    UINT_PTR adviseCtx_ = 0;
    bool hasCred_ = false;
    std::wstring domain_;
    std::wstring username_;
    std::wstring password_;
    std::atomic<bool> stopFlag_{false};
    std::atomic<bool> workerRunning_{false};
    std::atomic<bool> autoWakeTriggered_{false};
    std::thread worker_;
};

class CHelloBridgeProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray {
public:
    CHelloBridgeProvider() : cRef_(1) { g_cRef++; }
    ~CHelloBridgeProvider() {
        if (pCred_) pCred_->Release();
        if (pEvents_) pEvents_->Release();
        g_cRef--;
    }

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        if (riid == IID_ICredentialProviderSetUserArray) {
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&cRef_); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG c = InterlockedDecrement(&cRef_);
        if (c == 0) delete this;
        return c;
    }

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override {
        if (!users) return E_INVALIDARG;
        DWORD count = 0;
        if (SUCCEEDED(users->GetCount(&count)) && count > 0) {
            ICredentialProviderUser* user = nullptr;
            if (SUCCEEDED(users->GetAt(0, &user)) && user) {
                PWSTR sid = nullptr;
                if (SUCCEEDED(user->GetSid(&sid)) && sid) {
                    firstUserSid_ = sid;
                    CoTaskMemFree(sid);
                }
                PWSTR qual = nullptr;
                if (SUCCEEDED(user->GetStringValue(PKEY_Identity_QualifiedUserName, &qual)) && qual) {
                    firstQualifiedUser_ = qual;
                    CoTaskMemFree(qual);
                }
                user->Release();
            }
        }
        return S_OK;
    }

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        LogCP(("SetUsageScenario cpus=" + std::to_string((int)cpus)).c_str());
        switch (cpus) {
            case CPUS_LOGON:
            case CPUS_UNLOCK_WORKSTATION:
            case CPUS_CREDUI:
                cpus_ = cpus;
                return S_OK;
            default:
                return E_NOTIMPL;
        }
    }

    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override {
        if (pEvents_) pEvents_->Release();
        pEvents_ = pcpe;
        if (pEvents_) pEvents_->AddRef();
        adviseCtx_ = upAdviseContext;
        if (pCred_) pCred_->SetProviderEvents(pEvents_, adviseCtx_);
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        if (pEvents_) {
            pEvents_->Release();
            pEvents_ = nullptr;
        }
        if (pCred_) pCred_->SetProviderEvents(nullptr, 0);
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        if (!pdwCount) return E_POINTER;
        *pdwCount = FID_NUM_FIELDS;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (!ppcpfd) return E_POINTER;
        if (dwIndex >= FID_NUM_FIELDS) return E_INVALIDARG;
        auto* pDesc = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        if (!pDesc) return E_OUTOFMEMORY;
        pDesc->dwFieldID = s_rgCredProvFieldDescriptors[dwIndex].dwFieldID;
        pDesc->cpft = s_rgCredProvFieldDescriptors[dwIndex].cpft;
        pDesc->guidFieldType = GUID_NULL;
        HRESULT hr = AllocCoTaskStr(s_rgCredProvFieldDescriptors[dwIndex].pszLabel, &pDesc->pszLabel);
        if (FAILED(hr)) {
            CoTaskMemFree(pDesc);
            return hr;
        }
        *ppcpfd = pDesc;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;
        if (!pCred_) {
            pCred_ = new (std::nothrow) CHelloBridgeCredential(cpus_, firstUserSid_, firstQualifiedUser_);
            if (!pCred_) return E_OUTOFMEMORY;
            if (pEvents_) pCred_->SetProviderEvents(pEvents_, adviseCtx_);
        }
        // Do NOT wake phone during GetCredentialCount (which runs behind the Lock Screen wallpaper
        // right when Win+L is pressed!). Instead, wait until SetSelected() when the user dismisses
        // the Lock Screen curtain to enter the login screen!
        LogCP(("GetCredentialCount cpus=" + std::to_string((int)cpus_) + " ready=" + std::to_string(pCred_->HasCredentialReady())).c_str());
        *pdwCount = 1;
        if (pCred_->HasCredentialReady()) {
            *pdwDefault = 0;
            *pbAutoLogonWithDefault = TRUE;
        } else if (cpus_ == CPUS_LOGON || cpus_ == CPUS_UNLOCK_WORKSTATION) {
            *pdwDefault = 0;
            *pbAutoLogonWithDefault = FALSE;
        } else {
            *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
            *pbAutoLogonWithDefault = FALSE;
        }
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        if (!ppcpc) return E_POINTER;
        if (dwIndex != 0 || !pCred_) return E_INVALIDARG;
        return pCred_->QueryInterface(IID_ICredentialProviderCredential, (void**)ppcpc);
    }

private:
    LONG cRef_;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus_ = CPUS_LOGON;
    std::wstring firstUserSid_;
    std::wstring firstQualifiedUser_;
    CHelloBridgeCredential* pCred_ = nullptr;
    ICredentialProviderEvents* pEvents_ = nullptr;
    UINT_PTR adviseCtx_ = 0;
};

class CHelloBridgeClassFactory final : public IClassFactory {
public:
    CHelloBridgeClassFactory() : cRef_(1) { g_cRef++; }
    ~CHelloBridgeClassFactory() { g_cRef--; }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&cRef_); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG c = InterlockedDecrement(&cRef_);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* pProv = new (std::nothrow) CHelloBridgeProvider();
        if (!pProv) return E_OUTOFMEMORY;
        HRESULT hr = pProv->QueryInterface(riid, ppv);
        pProv->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) g_cRef++;
        else g_cRef--;
        return S_OK;
    }

private:
    LONG cRef_;
};

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_hInst = hModule;
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow() {
    return (g_cRef == 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (!IsEqualCLSID(rclsid, CLSID_HelloBridgeCP)) return CLASS_E_CLASSNOTAVAILABLE;
    auto* pFact = new (std::nothrow) CHelloBridgeClassFactory();
    if (!pFact) return E_OUTOFMEMORY;
    HRESULT hr = pFact->QueryInterface(riid, ppv);
    pFact->Release();
    return hr;
}

STDAPI DllRegisterServer() { return S_OK; }
STDAPI DllUnregisterServer() { return S_OK; }
