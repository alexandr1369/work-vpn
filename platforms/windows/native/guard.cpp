#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <rpc.h>
#include <initguid.h>
#include <fwpmu.h>
#include <array>
#include <vector>
#include <utility>

#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "advapi32.lib")

namespace {
// Dedicated provider/sublayer and deterministic filter keys; no global firewall edits.
GUID provider = {0x8bef3a2a,0xc0ad,0x443d,{0xbf,0x43,0x86,0x18,0x42,0x8b,0x0f,0x01}};
GUID sublayer = {0x8bef3a2a,0xc0ad,0x443d,{0xbf,0x43,0x86,0x18,0x42,0x8b,0x0f,0x02}};
constexpr UINT32 persistent = FWPM_FILTER_FLAG_PERSISTENT;
constexpr UINT32 boot = FWPM_FILTER_FLAG_BOOTTIME;
HANDLE allowedSession = nullptr;

GUID key(unsigned index) {
    GUID value = provider;
    value.Data4[7] = static_cast<BYTE>(0x20 + index);
    return value;
}

bool equal(const GUID& a, const GUID& b) { return InlineIsEqualGUID(a,b) != 0; }

struct Engine {
    HANDLE handle = nullptr;
    explicit Engine(bool dynamic = false) {
        FWPM_SESSION0 session{};
        session.flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0;
        result = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &handle);
    }
    ~Engine() { if (handle) FwpmEngineClose0(handle); }
    DWORD result;
};

FWPM_FILTER_CONDITION0 u8(const GUID& field, UINT8 value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey=field; c.matchType=FWP_MATCH_EQUAL;
    c.conditionValue.type=FWP_UINT8; c.conditionValue.uint8=value; return c;
}
FWPM_FILTER_CONDITION0 u16(const GUID& field, UINT16 value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey=field; c.matchType=FWP_MATCH_EQUAL;
    c.conditionValue.type=FWP_UINT16; c.conditionValue.uint16=value; return c;
}
FWPM_FILTER_CONDITION0 u32(const GUID& field, UINT32 value, FWP_MATCH_TYPE match=FWP_MATCH_EQUAL) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey=field; c.matchType=match;
    c.conditionValue.type=FWP_UINT32; c.conditionValue.uint32=value; return c;
}
FWPM_FILTER_CONDITION0 u64(const GUID& field, UINT64* value) {
    FWPM_FILTER_CONDITION0 c{};
    c.fieldKey=field; c.matchType=FWP_MATCH_EQUAL;
    c.conditionValue.type=FWP_UINT64; c.conditionValue.uint64=value; return c;
}
struct Rule {
    unsigned index;
    GUID layer;
    UINT32 flags;
    FWP_ACTION_TYPE action;
    UINT8 weight;
    std::vector<FWPM_FILTER_CONDITION0> conditions;
};

// Packet transport includes raw outbound traffic. Forwarding is denied separately.
// No IPv6 outside-loopback exception is enabled in the initial IPv4 VPN product.
std::vector<Rule> rules(UINT32 gateway, UINT16 port) {
    std::vector<Rule> result;
    for (UINT32 lifetime : {boot,persistent}) {
        unsigned offset = lifetime == boot ? 0 : 10;
        auto add = [&](unsigned i, const GUID& layer, FWP_ACTION_TYPE action, UINT8 weight,
                       std::vector<FWPM_FILTER_CONDITION0> conditions = {}) {
            result.push_back({offset+i,layer,lifetime,action,weight,std::move(conditions)});
        };
        auto loop = u32(FWPM_CONDITION_FLAGS,FWP_CONDITION_FLAG_IS_LOOPBACK,FWP_MATCH_FLAGS_ALL_SET);
        add(0,FWPM_LAYER_OUTBOUND_TRANSPORT_V4,FWP_ACTION_BLOCK,1);
        add(1,FWPM_LAYER_OUTBOUND_TRANSPORT_V6,FWP_ACTION_BLOCK,1);
        add(2,FWPM_LAYER_OUTBOUND_TRANSPORT_V4,FWP_ACTION_PERMIT,15,{loop});
        add(3,FWPM_LAYER_OUTBOUND_TRANSPORT_V6,FWP_ACTION_PERMIT,15,{loop});
        add(4,FWPM_LAYER_IPFORWARD_V4,FWP_ACTION_BLOCK,1);
        add(5,FWPM_LAYER_IPFORWARD_V6,FWP_ACTION_BLOCK,1);
        add(6,FWPM_LAYER_OUTBOUND_TRANSPORT_V4,FWP_ACTION_PERMIT,15,{
            u8(FWPM_CONDITION_IP_PROTOCOL,IPPROTO_UDP),
            u16(FWPM_CONDITION_IP_LOCAL_PORT,68),u16(FWPM_CONDITION_IP_REMOTE_PORT,67),
            u32(FWPM_CONDITION_IP_REMOTE_ADDRESS,0xffffffff)});
        if (lifetime == persistent)
            add(7,FWPM_LAYER_OUTBOUND_TRANSPORT_V4,FWP_ACTION_PERMIT,15,{
                u32(FWPM_CONDITION_IP_REMOTE_ADDRESS,gateway),
                u8(FWPM_CONDITION_IP_PROTOCOL,IPPROTO_TCP),u16(FWPM_CONDITION_IP_REMOTE_PORT,port)});
    }
    return result;
}

UINT32 flags(const Rule& rule) {
    return rule.flags | (rule.action == FWP_ACTION_BLOCK ? FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT : 0);
}

constexpr bool filterFlagsMatch(UINT32 actual, UINT32 expected) {
    // BFE can index IPv4 address filters even if the caller did not request it.
    UINT32 metadata = FWPM_FILTER_FLAG_INDEXED;
    if (expected & boot) metadata |= FWPM_FILTER_FLAG_DISABLED;
    return (actual & ~metadata) == expected;
}

static_assert(filterFlagsMatch(persistent | FWPM_FILTER_FLAG_INDEXED, persistent));
static_assert(filterFlagsMatch(boot | FWPM_FILTER_FLAG_DISABLED | FWPM_FILTER_FLAG_INDEXED, boot));
static_assert(!filterFlagsMatch(persistent | FWPM_FILTER_FLAG_DISABLED, persistent));
static_assert(!filterFlagsMatch(persistent, persistent | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT));

DWORD addRule(HANDLE engine, const Rule& rule) {
    FWPM_FILTER0 filter{};
    filter.filterKey=key(rule.index);
    filter.displayData.name=const_cast<wchar_t*>(L"Work VPN");
    filter.providerKey=&provider; filter.subLayerKey=sublayer; filter.layerKey=rule.layer;
    filter.flags=flags(rule); filter.action.type=rule.action;
    filter.weight.type=FWP_UINT8; filter.weight.uint8=rule.weight;
    filter.numFilterConditions=static_cast<UINT32>(rule.conditions.size());
    filter.filterCondition=const_cast<FWPM_FILTER_CONDITION0*>(rule.conditions.data());
    return FwpmFilterAdd0(engine,&filter,nullptr,nullptr);
}
bool conditionEqual(const FWPM_FILTER_CONDITION0& a,const FWPM_FILTER_CONDITION0& b) {
    if (!equal(a.fieldKey,b.fieldKey) || a.matchType!=b.matchType ||
        a.conditionValue.type!=b.conditionValue.type) return false;
    auto& x=a.conditionValue; auto& y=b.conditionValue;
    switch(x.type) {
        case FWP_UINT8: return x.uint8==y.uint8;
        case FWP_UINT16: return x.uint16==y.uint16;
        case FWP_UINT32: return x.uint32==y.uint32;
        case FWP_UINT64: return x.uint64 && y.uint64 && *x.uint64==*y.uint64;
        default: return false;
    }
}
DWORD verifyRule(HANDLE engine,const Rule& rule) {
    FWPM_FILTER0* filter=nullptr;
    GUID id=key(rule.index);
    DWORD rc=FwpmFilterGetByKey0(engine,&id,&filter);
    if (rc) return rc;
    bool ok=filter->providerKey && equal(*filter->providerKey,provider) &&
        equal(filter->subLayerKey,sublayer) && equal(filter->layerKey,rule.layer) &&
        filterFlagsMatch(filter->flags,flags(rule)) && filter->action.type==rule.action &&
        filter->weight.type==FWP_UINT8 && filter->weight.uint8==rule.weight &&
        filter->numFilterConditions==rule.conditions.size();
    for (const auto& wanted : rule.conditions) {
        bool found=false;
        for (UINT32 j=0;j<filter->numFilterConditions;++j)
            if (conditionEqual(wanted,filter->filterCondition[j])) { found=true; break; }
        if (!found) { ok=false; break; }
    }
    FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
    return ok ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
DWORD eraseRule(HANDLE engine,unsigned index) {
    GUID id=key(index); FWPM_FILTER0* current=nullptr;
    DWORD rc=FwpmFilterGetByKey0(engine,&id,&current);
    if (rc==FWP_E_FILTER_NOT_FOUND) return ERROR_SUCCESS;
    if(rc) return rc;
    bool owned=current->providerKey && equal(*current->providerKey,provider) &&
        equal(current->subLayerKey,sublayer);
    FwpmFreeMemory0(reinterpret_cast<void**>(&current));
    return owned ? FwpmFilterDeleteByKey0(engine,&id) : ERROR_ACCESS_DENIED;
}
DWORD ensureProvider(HANDLE engine) {
    FWPM_PROVIDER0 p{};
    p.providerKey=provider; p.flags=FWPM_PROVIDER_FLAG_PERSISTENT;
    p.displayData.name=const_cast<wchar_t*>(L"Work VPN");
    DWORD rc=FwpmProviderAdd0(engine,&p,nullptr);
    if(rc && rc!=FWP_E_ALREADY_EXISTS) return rc;
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey=sublayer; sub.providerKey=&provider;
    sub.displayData.name=const_cast<wchar_t*>(L"Work VPN");
    sub.flags=FWPM_SUBLAYER_FLAG_PERSISTENT; sub.weight=0xfffe;
    rc=FwpmSubLayerAdd0(engine,&sub,nullptr);
    if(rc && rc!=FWP_E_ALREADY_EXISTS) return rc;
    FWPM_SUBLAYER0* existing=nullptr;
    rc=FwpmSubLayerGetByKey0(engine,&sublayer,&existing);
    if(rc) return rc;
    bool ok=existing->providerKey && equal(*existing->providerKey,provider) &&
        existing->flags==sub.flags && existing->weight==sub.weight;
    FwpmFreeMemory0(reinterpret_cast<void**>(&existing));
    return ok ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}
DWORD seal() {
    if (!allowedSession) return ERROR_SUCCESS;
    DWORD rc=FwpmEngineClose0(allowedSession);
    if(!rc) allowedSession=nullptr;
    return rc;
}
Rule tunnelRule(UINT64* luid,UINT32 address) {
    return {20,FWPM_LAYER_OUTBOUND_TRANSPORT_V4,0,FWP_ACTION_PERMIT,15,{
        u64(FWPM_CONDITION_IP_LOCAL_INTERFACE,luid),
        u32(FWPM_CONDITION_IP_LOCAL_ADDRESS,address)}};
}
}

#define EXPORT extern "C" __declspec(dllexport) DWORD WINAPI
EXPORT wv_seal() { return seal(); }
EXPORT wv_arm(UINT32 gateway,UINT16 port) {
    DWORD rc=seal(); if(rc) return rc;
    Engine engine; if(engine.result) return engine.result;
    rc=FwpmTransactionBegin0(engine.handle,0); if(rc) return rc;
    rc=ensureProvider(engine.handle);
    if(!rc) {
        for(const auto& rule : rules(gateway,port)) {
            rc=eraseRule(engine.handle,rule.index);
            if(!rc) rc=addRule(engine.handle,rule);
            if(rc) break;
        }
    }
    if(!rc) rc=FwpmTransactionCommit0(engine.handle);
    if(rc) FwpmTransactionAbort0(engine.handle);
    return rc;
}
EXPORT wv_verify(UINT32 gateway,UINT16 port) {
    Engine engine; if(engine.result) return engine.result;
    for(const auto& rule:rules(gateway,port)) {
        DWORD rc=verifyRule(engine.handle,rule); if(rc) return rc;
    }
    return ERROR_SUCCESS;
}
EXPORT wv_permit(UINT64 luid,UINT32 address) {
    DWORD rc=seal(); if(rc) return rc;
    Engine engine(true); if(engine.result) return engine.result;
    rc=addRule(engine.handle,tunnelRule(&luid,address));
    if(!rc) { allowedSession=engine.handle; engine.handle=nullptr; }
    return rc;
}
EXPORT wv_verify_permit(UINT64 luid,UINT32 address) {
    if(!allowedSession) return ERROR_NOT_FOUND;
    return verifyRule(allowedSession,tunnelRule(&luid,address));
}
EXPORT wv_disarm() {
    DWORD rc=seal(); if(rc) return rc;
    Engine engine; if(engine.result) return engine.result;
    rc=FwpmTransactionBegin0(engine.handle,0); if(rc) return rc;
    for(unsigned index=0;index<=20 && !rc;++index) rc=eraseRule(engine.handle,index);
    if(!rc) {
        rc=FwpmSubLayerDeleteByKey0(engine.handle,&sublayer);
        if(rc==FWP_E_SUBLAYER_NOT_FOUND) rc=ERROR_SUCCESS;
    }
    if(!rc) {
        rc=FwpmProviderDeleteByKey0(engine.handle,&provider);
        if(rc==FWP_E_PROVIDER_NOT_FOUND) rc=ERROR_SUCCESS;
    }
    if(!rc) rc=FwpmTransactionCommit0(engine.handle);
    if(rc) FwpmTransactionAbort0(engine.handle);
    return rc;
}
EXPORT wv_is_clear() {
    Engine engine; if(engine.result) return engine.result;
    for(unsigned index=0;index<=20;++index) {
        GUID id=key(index); FWPM_FILTER0* filter=nullptr;
        DWORD rc=FwpmFilterGetByKey0(engine.handle,&id,&filter);
        if(!rc) { FwpmFreeMemory0(reinterpret_cast<void**>(&filter)); return ERROR_BUSY; }
        if(rc!=FWP_E_FILTER_NOT_FOUND) return rc;
    }
    FWPM_SUBLAYER0* ownSublayer=nullptr;
    DWORD rc=FwpmSubLayerGetByKey0(engine.handle,&sublayer,&ownSublayer);
    if(!rc) { FwpmFreeMemory0(reinterpret_cast<void**>(&ownSublayer)); return ERROR_BUSY; }
    if(rc!=FWP_E_SUBLAYER_NOT_FOUND) return rc;
    FWPM_PROVIDER0* ownProvider=nullptr;
    rc=FwpmProviderGetByKey0(engine.handle,&provider,&ownProvider);
    if(!rc) { FwpmFreeMemory0(reinterpret_cast<void**>(&ownProvider)); return ERROR_BUSY; }
    return rc==FWP_E_PROVIDER_NOT_FOUND ? ERROR_SUCCESS : rc;
}
EXPORT wv_job(HANDLE process,HANDLE* result) {
    *result=CreateJobObjectW(nullptr,nullptr);
    if(!*result) return GetLastError();
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(*result,JobObjectExtendedLimitInformation,&limits,sizeof(limits)) ||
        !AssignProcessToJobObject(*result,process)) {
        DWORD rc=GetLastError(); CloseHandle(*result); *result=nullptr; return rc;
    }
    return ERROR_SUCCESS;
}
EXPORT wv_stop(DWORD pid) {
    if(!AttachConsole(pid)) return GetLastError();
    std::array<DWORD,2> processes{};
    const DWORD count=GetConsoleProcessList(processes.data(), static_cast<DWORD>(processes.size()));
    if(!count) return GetLastError();
    const DWORD helper=GetCurrentProcessId();
    if(count!=processes.size() ||
       !((processes[0]==pid && processes[1]==helper) ||
         (processes[1]==pid && processes[0]==helper))) return ERROR_BUSY;
    if(!SetConsoleCtrlHandler(nullptr,TRUE)) return GetLastError();
    return GenerateConsoleCtrlEvent(CTRL_C_EVENT,0) ? ERROR_SUCCESS : GetLastError();
}

EXPORT wv_pipe_client_token(HANDLE pipe,HANDLE* token) {
    *token=nullptr;
    if(!ImpersonateNamedPipeClient(pipe)) return GetLastError();
    DWORD result=OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,token) ? ERROR_SUCCESS : GetLastError();
    // Do not return to managed service code while the caller is impersonated.
    if(!RevertToSelf()) RaiseFailFastException(nullptr,nullptr,0);
    return result;
}
