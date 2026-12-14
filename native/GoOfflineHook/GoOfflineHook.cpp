// GoOfflineHook.dll — makes the host process see what it would see in airplane mode:
// name lookups fail, remote connects return WSAENETUNREACH, adapters report down,
// while localhost and other local IPC keep working.
//
// Hooking is IAT-only. Import slots are matched by resolved address (so by-ordinal and
// api-set imports are caught) and GetProcAddress is hooked for dynamic lookups. The
// real functions are never modified, so allowed traffic simply calls through.
//
// Every intercepted call is reported to GoOffline for its "Save report" button.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <windns.h>
#include <wininet.h>
#include <objbase.h>
#include <sddl.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")

static HMODULE g_self;
static wchar_t g_selfPath[MAX_PATH];
#define LOG_PIPE L"\\\\.\\pipe\\GoOfflineLog"
static LONG    g_logLines;
static HANDLE  g_online; // signalled by GoOffline when this process is switched back online

static bool Offline() {
    if (!g_online) return true;
    DWORD err = GetLastError();
    bool off = WaitForSingleObject(g_online, 0) != WAIT_OBJECT_0;
    SetLastError(err);
    return off;
}

// Lines go to GoOffline over a pipe, so no process ever writes a log file. SECURITY_ANONYMOUS
// stops whoever owns the pipe from impersonating us if we are a privileged service.
static void WriteWithTimeout(HANDLE pipe, const char* data, DWORD size, DWORD ms) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return;
    DWORD written;
    // Whoever owns the pipe must not be able to stall the program by not reading.
    if (!WriteFile(pipe, data, size, nullptr, &ov) && GetLastError() == ERROR_IO_PENDING &&
        WaitForSingleObject(ov.hEvent, ms) != WAIT_OBJECT_0) {
        CancelIo(pipe);
        GetOverlappedResult(pipe, &ov, &written, TRUE);
    }
    CloseHandle(ov.hEvent);
}

// writeMs/retries are larger on the crash path: the process is dying, so a brief stall to
// get the fault location delivered is worth more than the anti-stall protection.
static void LogImpl(DWORD writeMs, int retries, DWORD busyWaitMs, const wchar_t* fmt, va_list a) {
    wchar_t msg[700];
    int n = swprintf_s(msg, L"%lu|", GetCurrentProcessId());
    _vsnwprintf_s(msg + n, 700 - n, _TRUNCATE, fmt, a);

    char utf8[2100];
    int len = WideCharToMultiByte(CP_UTF8, 0, msg, -1, utf8, sizeof(utf8), nullptr, nullptr);
    for (int attempt = 0; len > 1 && attempt < retries; ++attempt) {
        HANDLE pipe = CreateFileW(LOG_PIPE, FILE_WRITE_DATA, 0, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            WriteWithTimeout(pipe, utf8, len - 1, writeMs);
            CloseHandle(pipe);
            break;
        }
        if (GetLastError() != ERROR_PIPE_BUSY) break; // GoOffline isn't listening
        WaitNamedPipeW(LOG_PIPE, busyWaitMs);
    }
}

static void Log(const wchar_t* fmt, ...) {
    DWORD err = GetLastError();
    if (InterlockedIncrement(&g_logLines) <= 2000) {
        va_list a; va_start(a, fmt);
        LogImpl(100, 3, 30, fmt, a);
        va_end(a);
    }
    SetLastError(err);
}

// Used only from the fault handler: the process is about to die, so wait longer and retry
// harder to make sure the crash location reaches GoOffline before the pipe is torn down.
static void LogCrash(const wchar_t* fmt, ...) {
    DWORD err = GetLastError();
    va_list a; va_start(a, fmt);
    LogImpl(1500, 10, 100, fmt, a);
    va_end(a);
    SetLastError(err);
}

// --- What counts as local ----------------------------------------------------

static bool IsLocalAddr(const sockaddr* a) {
    if (!a || !Offline()) return true;
    if (a->sa_family == AF_INET) {
        const BYTE* b = (const BYTE*)&((const sockaddr_in*)a)->sin_addr;
        return b[0] == 127;
    }
    if (a->sa_family == AF_INET6) {
        const in6_addr* v6 = &((const sockaddr_in6*)a)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(v6)) return true;
        return IN6_IS_ADDR_V4MAPPED(v6) && v6->u.Byte[12] == 127;
    }
    return true; // AF_UNIX, Bluetooth, Hyper-V sockets: unaffected by airplane mode
}

// Names Windows can still resolve with no network: IP literals, localhost, this PC.
static bool IsLocalName(const wchar_t* n) {
    if (!n || !*n || !Offline()) return true;
    in_addr v4; in6_addr v6;
    if (InetPtonW(AF_INET, n, &v4) == 1 || InetPtonW(AF_INET6, n, &v6) == 1) return true;
    if (!_wcsicmp(n, L"localhost") || !_wcsicmp(n, L"localhost.")) return true;
    wchar_t host[256]; DWORD len = 256;
    if (GetComputerNameExW(ComputerNameDnsHostname, host, &len) && !_wcsicmp(n, host)) return true;
    return false;
}

static const wchar_t* Widen(const char* s, wchar_t (&buf)[512]) {
    if (!s) return nullptr;
    if (!MultiByteToWideChar(CP_UTF8, 0, s, -1, buf, 512)) buf[0] = 0;
    return buf;
}

static void LogAddr(const wchar_t* what, const sockaddr* a) {
    wchar_t ip[64] = L"?"; int port = 0;
    if (a && a->sa_family == AF_INET) {
        auto s = (const sockaddr_in*)a;
        InetNtopW(AF_INET, &s->sin_addr, ip, 64); port = ntohs(s->sin_port);
    } else if (a && a->sa_family == AF_INET6) {
        auto s = (const sockaddr_in6*)a;
        InetNtopW(AF_INET6, &s->sin6_addr, ip, 64); port = ntohs(s->sin6_port);
    }
    Log(L"%s blocked: %s port %d", what, ip, port);
}

// --- Real functions ----------------------------------------------------------

#define REAL(name) static decltype(&name) Real_##name
REAL(connect);           REAL(WSAConnect);        REAL(sendto);          REAL(WSASendTo);
REAL(WSAIoctl);          REAL(getaddrinfo);       REAL(GetAddrInfoW);    REAL(GetAddrInfoExA);
REAL(GetAddrInfoExW);    REAL(gethostbyname);     REAL(WSAConnectByNameA); REAL(WSAConnectByNameW);
REAL(DnsQuery_A);        REAL(DnsQuery_W);        REAL(DnsQuery_UTF8);   REAL(DnsQueryEx);
REAL(GetAdaptersAddresses); REAL(InternetGetConnectedState);
REAL(InternetGetConnectedStateExA); REAL(InternetGetConnectedStateExW);
REAL(InternetCheckConnectionA); REAL(InternetCheckConnectionW);
static BOOL (WINAPI *Real_IsNetworkAlive)(LPDWORD);
static LPFN_CONNECTEX Real_ConnectEx;

// --- Sockets -----------------------------------------------------------------

static int Unreachable(const wchar_t* what, const sockaddr* a) {
    LogAddr(what, a);
    WSASetLastError(WSAENETUNREACH);
    return SOCKET_ERROR;
}

static int WSAAPI Hook_connect(SOCKET s, const sockaddr* a, int len) {
    return IsLocalAddr(a) ? Real_connect(s, a, len) : Unreachable(L"connect", a);
}
static int WSAAPI Hook_WSAConnect(SOCKET s, const sockaddr* a, int len, LPWSABUF in, LPWSABUF out, LPQOS sq, LPQOS gq) {
    return IsLocalAddr(a) ? Real_WSAConnect(s, a, len, in, out, sq, gq) : Unreachable(L"WSAConnect", a);
}
static int WSAAPI Hook_sendto(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen) {
    return IsLocalAddr(to) ? Real_sendto(s, buf, len, flags, to, tolen) : Unreachable(L"sendto", to);
}
static int WSAAPI Hook_WSASendTo(SOCKET s, LPWSABUF bufs, DWORD n, LPDWORD sent, DWORD flags, const sockaddr* to,
                                 int tolen, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    return IsLocalAddr(to) ? Real_WSASendTo(s, bufs, n, sent, flags, to, tolen, ov, cr) : Unreachable(L"WSASendTo", to);
}
static BOOL PASCAL Hook_ConnectEx(SOCKET s, const sockaddr* a, int len, PVOID data, DWORD n, LPDWORD sent, LPOVERLAPPED ov) {
    if (IsLocalAddr(a)) return Real_ConnectEx(s, a, len, data, n, sent, ov);
    Unreachable(L"ConnectEx", a);
    return FALSE;
}
// ConnectEx is only handed out through WSAIoctl, so swap the pointer on the way back.
static int WSAAPI Hook_WSAIoctl(SOCKET s, DWORD code, LPVOID in, DWORD cbIn, LPVOID out, DWORD cbOut,
                                LPDWORD ret, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    int r = Real_WSAIoctl(s, code, in, cbIn, out, cbOut, ret, ov, cr);
    static const GUID connectEx = WSAID_CONNECTEX;
    if (r == 0 && code == SIO_GET_EXTENSION_FUNCTION_POINTER && in && cbIn >= sizeof(GUID) &&
        out && cbOut >= sizeof(void*) && IsEqualGUID(*(const GUID*)in, connectEx)) {
        Real_ConnectEx = *(LPFN_CONNECTEX*)out;
        *(LPFN_CONNECTEX*)out = Hook_ConnectEx;
    }
    return r;
}

// --- Name resolution ---------------------------------------------------------

static bool Refuse(const wchar_t* what, const wchar_t* name) {
    if (IsLocalName(name)) return false;
    Log(L"%s blocked: %s", what, name);
    WSASetLastError(WSAHOST_NOT_FOUND);
    return true;
}

static INT WSAAPI Hook_getaddrinfo(PCSTR node, PCSTR svc, const ADDRINFOA* hints, PADDRINFOA* res) {
    wchar_t w[512];
    if (Refuse(L"getaddrinfo", Widen(node, w))) return WSAHOST_NOT_FOUND;
    return Real_getaddrinfo(node, svc, hints, res);
}
static INT WSAAPI Hook_GetAddrInfoW(PCWSTR node, PCWSTR svc, const ADDRINFOW* hints, PADDRINFOW* res) {
    if (Refuse(L"GetAddrInfoW", node)) return WSAHOST_NOT_FOUND;
    return Real_GetAddrInfoW(node, svc, hints, res);
}
static INT WSAAPI Hook_GetAddrInfoExA(PCSTR node, PCSTR svc, DWORD ns, LPGUID id, const ADDRINFOEXA* hints,
        PADDRINFOEXA* res, timeval* to, LPOVERLAPPED ov, LPLOOKUPSERVICE_COMPLETION_ROUTINE cr, LPHANDLE h) {
    wchar_t w[512];
    if (Refuse(L"GetAddrInfoExA", Widen(node, w))) return WSAHOST_NOT_FOUND;
    return Real_GetAddrInfoExA(node, svc, ns, id, hints, res, to, ov, cr, h);
}
static INT WSAAPI Hook_GetAddrInfoExW(PCWSTR node, PCWSTR svc, DWORD ns, LPGUID id, const ADDRINFOEXW* hints,
        PADDRINFOEXW* res, timeval* to, LPOVERLAPPED ov, LPLOOKUPSERVICE_COMPLETION_ROUTINE cr, LPHANDLE h) {
    if (Refuse(L"GetAddrInfoExW", node)) return WSAHOST_NOT_FOUND;
    return Real_GetAddrInfoExW(node, svc, ns, id, hints, res, to, ov, cr, h);
}
static hostent* WSAAPI Hook_gethostbyname(const char* name) {
    wchar_t w[512];
    if (Refuse(L"gethostbyname", Widen(name, w))) return nullptr;
    return Real_gethostbyname(name);
}
static BOOL PASCAL Hook_WSAConnectByNameA(SOCKET s, LPCSTR node, LPCSTR svc, LPDWORD ll, LPSOCKADDR la,
        LPDWORD rl, LPSOCKADDR ra, const timeval* to, LPWSAOVERLAPPED ov) {
    wchar_t w[512];
    if (Refuse(L"WSAConnectByNameA", Widen(node, w))) return FALSE;
    return Real_WSAConnectByNameA(s, node, svc, ll, la, rl, ra, to, ov);
}
static BOOL PASCAL Hook_WSAConnectByNameW(SOCKET s, LPWSTR node, LPWSTR svc, LPDWORD ll, LPSOCKADDR la,
        LPDWORD rl, LPSOCKADDR ra, const timeval* to, LPWSAOVERLAPPED ov) {
    if (Refuse(L"WSAConnectByNameW", node)) return FALSE;
    return Real_WSAConnectByNameW(s, node, svc, ll, la, rl, ra, to, ov);
}
static DNS_STATUS WINAPI Hook_DnsQuery_A(PCSTR n, WORD type, DWORD opt, PVOID extra, PDNS_RECORD* res, PVOID* rsv) {
    wchar_t w[512];
    if (Refuse(L"DnsQuery_A", Widen(n, w))) return DNS_ERROR_RCODE_NAME_ERROR;
    return Real_DnsQuery_A(n, type, opt, extra, res, rsv);
}
static DNS_STATUS WINAPI Hook_DnsQuery_UTF8(PCSTR n, WORD type, DWORD opt, PVOID extra, PDNS_RECORD* res, PVOID* rsv) {
    wchar_t w[512];
    if (Refuse(L"DnsQuery_UTF8", Widen(n, w))) return DNS_ERROR_RCODE_NAME_ERROR;
    return Real_DnsQuery_UTF8(n, type, opt, extra, res, rsv);
}
static DNS_STATUS WINAPI Hook_DnsQuery_W(PCWSTR n, WORD type, DWORD opt, PVOID extra, PDNS_RECORD* res, PVOID* rsv) {
    if (Refuse(L"DnsQuery_W", n)) return DNS_ERROR_RCODE_NAME_ERROR;
    return Real_DnsQuery_W(n, type, opt, extra, res, rsv);
}
static DNS_STATUS WINAPI Hook_DnsQueryEx(PDNS_QUERY_REQUEST req, PDNS_QUERY_RESULT res, PDNS_QUERY_CANCEL cancel) {
    if (req && Refuse(L"DnsQueryEx", req->QueryName)) return DNS_ERROR_RCODE_NAME_ERROR;
    return Real_DnsQueryEx(req, res, cancel);
}

// --- "Am I online?" checks ---------------------------------------------------

static ULONG WINAPI Hook_GetAdaptersAddresses(ULONG family, ULONG flags, PVOID rsv, PIP_ADAPTER_ADDRESSES a, PULONG size) {
    ULONG r = Real_GetAdaptersAddresses(family, flags, rsv, a, size);
    if (r == ERROR_SUCCESS && Offline()) {
        for (; a; a = a->Next)
            if (a->IfType != IF_TYPE_SOFTWARE_LOOPBACK) a->OperStatus = IfOperStatusDown;
        Log(L"GetAdaptersAddresses: reported adapters down");
    }
    return r;
}
struct ConnectivityHint { int level, cost; BOOLEAN approachingLimit, overLimit, roaming; };
static DWORD (WINAPI *Real_GetNetworkConnectivityHint)(ConnectivityHint*);
static DWORD WINAPI Hook_GetNetworkConnectivityHint(ConnectivityHint* h) {
    if (!Offline()) return Real_GetNetworkConnectivityHint(h);
    if (!h) return ERROR_INVALID_PARAMETER;
    memset(h, 0, sizeof(*h));
    h->level = 1; // NetworkConnectivityLevelHintNone
    Log(L"GetNetworkConnectivityHint: reported no connectivity");
    return NO_ERROR;
}
static BOOL WINAPI Hook_IsNetworkAlive(LPDWORD flags) {
    if (!Offline()) return Real_IsNetworkAlive(flags);
    if (flags) *flags = 0;
    Log(L"IsNetworkAlive: reported offline");
    SetLastError(ERROR_SUCCESS);
    return FALSE;
}
static BOOL ReportOffline(LPDWORD flags) {
    if (flags) *flags = INTERNET_CONNECTION_OFFLINE;
    Log(L"InternetGetConnectedState: reported offline");
    return FALSE;
}
static BOOL WINAPI Hook_InternetGetConnectedState(LPDWORD flags, DWORD rsv) {
    return Offline() ? ReportOffline(flags) : Real_InternetGetConnectedState(flags, rsv);
}
static BOOL WINAPI Hook_InternetGetConnectedStateExA(LPDWORD flags, LPSTR name, DWORD cch, DWORD rsv) {
    if (!Offline()) return Real_InternetGetConnectedStateExA(flags, name, cch, rsv);
    if (name && cch) *name = 0;
    return ReportOffline(flags);
}
static BOOL WINAPI Hook_InternetGetConnectedStateExW(LPDWORD flags, LPWSTR name, DWORD cch, DWORD rsv) {
    if (!Offline()) return Real_InternetGetConnectedStateExW(flags, name, cch, rsv);
    if (name && cch) *name = 0;
    return ReportOffline(flags);
}
static BOOL WINAPI Hook_InternetCheckConnectionA(LPCSTR url, DWORD flags, DWORD rsv) {
    if (!Offline()) return Real_InternetCheckConnectionA(url, flags, rsv);
    Log(L"InternetCheckConnectionA: reported offline");
    SetLastError(ERROR_INTERNET_CANNOT_CONNECT); return FALSE;
}
static BOOL WINAPI Hook_InternetCheckConnectionW(LPCWSTR url, DWORD flags, DWORD rsv) {
    if (!Offline()) return Real_InternetCheckConnectionW(url, flags, rsv);
    Log(L"InternetCheckConnectionW: reported offline");
    SetLastError(ERROR_INTERNET_CANNOT_CONNECT); return FALSE;
}

// Network List Manager (COM): patch the answers on the object's vtable.
typedef HRESULT (STDMETHODCALLTYPE *NlmBool)(void*, VARIANT_BOOL*);
typedef HRESULT (STDMETHODCALLTYPE *NlmState)(void*, int*);
static NlmBool  Real_NlmInternet, Real_NlmConnected;
static NlmState Real_NlmConnectivity;
static HRESULT Nlm_False(VARIANT_BOOL* v) {
    if (!v) return E_POINTER;
    *v = VARIANT_FALSE; Log(L"NetworkListManager: reported not connected"); return S_OK;
}
static HRESULT STDMETHODCALLTYPE Nlm_Internet(void* self, VARIANT_BOOL* v) {
    return Offline() ? Nlm_False(v) : Real_NlmInternet(self, v);
}
static HRESULT STDMETHODCALLTYPE Nlm_Connected(void* self, VARIANT_BOOL* v) {
    return Offline() ? Nlm_False(v) : Real_NlmConnected(self, v);
}
static HRESULT STDMETHODCALLTYPE Nlm_Disconnected(void* self, int* v) {
    if (!Offline()) return Real_NlmConnectivity(self, v);
    if (!v) return E_POINTER;
    *v = 0; Log(L"NetworkListManager: reported disconnected"); return S_OK;
}

// Serialised: two threads saving and restoring the same page's protection can leave it
// read-only under the other's write. Nothing inside takes the loader lock.
static SRWLOCK g_patchLock = SRWLOCK_INIT;

static void WriteSlot(void** slot, void* value) {
    AcquireSRWLockExclusive(&g_patchLock);
    DWORD old;
    if (*slot != value && VirtualProtect(slot, sizeof(void*), PAGE_EXECUTE_READWRITE, &old)) {
        *slot = value;
        VirtualProtect(slot, sizeof(void*), old, &old);
    }
    ReleaseSRWLockExclusive(&g_patchLock);
}

static decltype(&CoCreateInstance) Real_CoCreateInstance;
static HRESULT WINAPI Hook_CoCreateInstance(REFCLSID clsid, LPUNKNOWN outer, DWORD ctx, REFIID iid, LPVOID* out) {
    HRESULT hr = Real_CoCreateInstance(clsid, outer, ctx, iid, out);
    static const GUID managerClass = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
    static const GUID managerIface = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
    if (SUCCEEDED(hr) && out && *out && IsEqualGUID(clsid, managerClass)) {
        IUnknown* mgr = nullptr;
        if (SUCCEEDED(((IUnknown*)*out)->QueryInterface(managerIface, (void**)&mgr))) {
            void** vt = *(void***)mgr;
            if (!Real_NlmConnectivity) {
                Real_NlmInternet     = (NlmBool)vt[11];
                Real_NlmConnected    = (NlmBool)vt[12];
                Real_NlmConnectivity = (NlmState)vt[13];
            }
            WriteSlot(&vt[11], (void*)Nlm_Internet);     // IsConnectedToInternet
            WriteSlot(&vt[12], (void*)Nlm_Connected);    // IsConnected
            WriteSlot(&vt[13], (void*)Nlm_Disconnected); // GetConnectivity
            mgr->Release();
        }
    }
    return hr;
}

// --- Child processes: hook helpers before they run ---------------------------

static void InjectChild(HANDLE proc) {
    BOOL mine = FALSE, theirs = FALSE;
    IsWow64Process(GetCurrentProcess(), &mine);
    IsWow64Process(proc, &theirs);
    if (mine != theirs) { Log(L"child has a different bitness, not hooked"); return; }

    SIZE_T size = (wcslen(g_selfPath) + 1) * sizeof(wchar_t);
    void* mem = VirtualAllocEx(proc, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return;
    if (WriteProcessMemory(proc, mem, g_selfPath, size, nullptr)) {
        auto load = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        HANDLE t = CreateRemoteThread(proc, nullptr, 0, load, mem, 0, nullptr);
        if (!t) Log(L"could not hook child (error %lu)", GetLastError());
        else {
            if (WaitForSingleObject(t, 10000) != WAIT_OBJECT_0) { CloseHandle(t); return; }
            CloseHandle(t);
        }
    }
    VirtualFreeEx(proc, mem, 0, MEM_RELEASE);
}

static decltype(&CreateProcessW) Real_CreateProcessW;
static decltype(&CreateProcessA) Real_CreateProcessA;
static decltype(&CreateProcessAsUserW) Real_CreateProcessAsUserW;
static decltype(&CreateProcessAsUserA) Real_CreateProcessAsUserA;
static decltype(&CreateProcessWithTokenW) Real_CreateProcessWithTokenW;

static void AfterCreate(LPPROCESS_INFORMATION pi, DWORD flags, const wchar_t* via) {
    Log(L"spawned child %lu via %s%s", pi->dwProcessId, via, Offline() ? L"" : L" (online, left alone)");
    if (Offline()) InjectChild(pi->hProcess);
    if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
}

static BOOL WINAPI Hook_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
        BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    BOOL ok = Real_CreateProcessW(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok) AfterCreate(pi, flags, L"CreateProcessW");
    return ok;
}
static BOOL WINAPI Hook_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
        BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    BOOL ok = Real_CreateProcessA(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok) AfterCreate(pi, flags, L"CreateProcessA");
    return ok;
}
// Services launch helpers into the user session with these, so acad's licensing agents are
// born through a service, not as a child of acad. Hook them too, so a hooked service's
// children are suspended and injected before they can fire their first (blocked) call.
static BOOL WINAPI Hook_CreateProcessAsUserW(HANDLE tok, LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa,
        LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    BOOL ok = Real_CreateProcessAsUserW(tok, app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok) AfterCreate(pi, flags, L"CreateProcessAsUserW");
    return ok;
}
static BOOL WINAPI Hook_CreateProcessAsUserA(HANDLE tok, LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa,
        LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    BOOL ok = Real_CreateProcessAsUserA(tok, app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok) AfterCreate(pi, flags, L"CreateProcessAsUserA");
    return ok;
}
static BOOL WINAPI Hook_CreateProcessWithTokenW(HANDLE tok, DWORD logonFlags, LPCWSTR app, LPWSTR cmd, DWORD flags,
        LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    BOOL ok = Real_CreateProcessWithTokenW(tok, logonFlags, app, cmd, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok) AfterCreate(pi, flags, L"CreateProcessWithTokenW");
    return ok;
}

// --- Loader ------------------------------------------------------------------

static decltype(&GetProcAddress) Real_GetProcAddress;

static FARPROC WINAPI Hook_GetProcAddress(HMODULE m, LPCSTR name);

// --- Hook table --------------------------------------------------------------

struct Hook {
    const wchar_t* dll;
    const char*    func;
    void*          replacement;
    void**         real;   // where to store the original, if the stub calls through
    void*          target; // resolved once the DLL is loaded
};

#define PASS(dll, name)          { dll, #name, (void*)Hook_##name, (void**)&Real_##name, nullptr }

static Hook g_hooks[] = {
    PASS(L"ws2_32.dll", connect),          PASS(L"ws2_32.dll", WSAConnect),
    PASS(L"ws2_32.dll", sendto),           PASS(L"ws2_32.dll", WSASendTo),
    PASS(L"ws2_32.dll", WSAIoctl),         PASS(L"ws2_32.dll", getaddrinfo),
    PASS(L"ws2_32.dll", GetAddrInfoW),     PASS(L"ws2_32.dll", GetAddrInfoExA),
    PASS(L"ws2_32.dll", GetAddrInfoExW),   PASS(L"ws2_32.dll", gethostbyname),
    PASS(L"ws2_32.dll", WSAConnectByNameA), PASS(L"ws2_32.dll", WSAConnectByNameW),
    PASS(L"dnsapi.dll", DnsQuery_A),       PASS(L"dnsapi.dll", DnsQuery_W),
    PASS(L"dnsapi.dll", DnsQuery_UTF8),    PASS(L"dnsapi.dll", DnsQueryEx),
    PASS(L"iphlpapi.dll", GetAdaptersAddresses),
    PASS(L"iphlpapi.dll", GetNetworkConnectivityHint),
    PASS(L"sensapi.dll", IsNetworkAlive),
    PASS(L"wininet.dll", InternetGetConnectedState),
    PASS(L"wininet.dll", InternetGetConnectedStateExA),
    PASS(L"wininet.dll", InternetGetConnectedStateExW),
    PASS(L"wininet.dll", InternetCheckConnectionA),
    PASS(L"wininet.dll", InternetCheckConnectionW),
    PASS(L"combase.dll", CoCreateInstance),
    // kernel32 and kernelbase export distinct addresses; match both.
    PASS(L"kernel32.dll", CreateProcessW), PASS(L"kernelbase.dll", CreateProcessW),
    PASS(L"kernel32.dll", CreateProcessA), PASS(L"kernelbase.dll", CreateProcessA),
    PASS(L"advapi32.dll", CreateProcessAsUserW), PASS(L"kernelbase.dll", CreateProcessAsUserW),
    PASS(L"advapi32.dll", CreateProcessAsUserA), PASS(L"kernel32.dll", CreateProcessAsUserA),
    PASS(L"advapi32.dll", CreateProcessWithTokenW),
    PASS(L"kernel32.dll", GetProcAddress), PASS(L"kernelbase.dll", GetProcAddress),
};

static void ResolveTargets() {
    for (auto& h : g_hooks) {
        if (h.target) continue;
        HMODULE m = GetModuleHandleW(h.dll);
        if (!m) continue;
        void* fn = (void*)GetProcAddress(m, h.func);
        if (!fn) continue;
        if (h.real && !*h.real) *h.real = fn;
        h.target = fn;
    }
}

static void* Replacement(void* fn) {
    for (auto& h : g_hooks)
        if (h.target == fn) return h.replacement;
    return nullptr;
}

static FARPROC WINAPI Hook_GetProcAddress(HMODULE m, LPCSTR name) {
    FARPROC fn = Real_GetProcAddress(m, name);
    void* r = fn ? Replacement((void*)fn) : nullptr;
    return r ? (FARPROC)r : fn;
}

// Delay-loaded imports are bound on first use by ntdll, past our GetProcAddress hook, so
// write the stub into the slot up front. WinHTTP reaches ws2_32 this way.
static void PatchDelayImports(BYTE* base, const IMAGE_DATA_DIRECTORY& dir) {
    if (!dir.VirtualAddress) return;
    for (auto d = (IMAGE_DELAYLOAD_DESCRIPTOR*)(base + dir.VirtualAddress); d->DllNameRVA; ++d) {
        if (!d->Attributes.RvaBased) continue;
        HMODULE target = GetModuleHandleA((const char*)(base + d->DllNameRVA));
        if (!target) continue;
        auto name = (IMAGE_THUNK_DATA*)(base + d->ImportNameTableRVA);
        auto slot = (IMAGE_THUNK_DATA*)(base + d->ImportAddressTableRVA);
        for (; name->u1.AddressOfData; ++name, ++slot) {
            LPCSTR func = IMAGE_SNAP_BY_ORDINAL(name->u1.Ordinal)
                ? MAKEINTRESOURCEA(IMAGE_ORDINAL(name->u1.Ordinal))
                : (LPCSTR)((IMAGE_IMPORT_BY_NAME*)(base + name->u1.AddressOfData))->Name;
            if (void* r = Replacement((void*)GetProcAddress(target, func)))
                WriteSlot((void**)&slot->u1.Function, r);
        }
    }
}

static void PatchModule(HMODULE mod) {
    if (!mod || mod == g_self || mod == GetModuleHandleW(L"kernel32.dll") ||
        mod == GetModuleHandleW(L"kernelbase.dll") || mod == GetModuleHandleW(L"ntdll.dll") ||
        mod == GetModuleHandleW(L"ws2_32.dll")) return;

    BYTE* base = (BYTE*)mod;
    auto dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    auto nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    PatchDelayImports(base, nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return;

    for (auto imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); imp->Name; ++imp)
        for (auto t = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk); t->u1.Function; ++t)
            if (void* r = Replacement((void*)t->u1.Function))
                WriteSlot((void**)&t->u1.Function, r);
}

static void PatchAllModules() {
    ResolveTargets();
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) return;
    DWORD count = needed / sizeof(HMODULE);
    if (count > 1024) count = 1024;
    for (DWORD i = 0; i < count; ++i) PatchModule(mods[i]);
}

// The loader calls this once per newly mapped DLL, after its imports are bound and before
// its code runs, holding the loader lock (so nothing can unload it underneath us).
struct DllNotification { ULONG flags; const void* fullName; const void* baseName; PVOID base; ULONG size; };
typedef VOID (CALLBACK *DllNotify)(ULONG, const DllNotification*, PVOID);
typedef LONG (NTAPI *RegisterDllNotify)(ULONG, DllNotify, PVOID, PVOID*);

static VOID CALLBACK OnDllEvent(ULONG reason, const DllNotification* data, PVOID) {
    if (reason != 1) return; // 1 = loaded
    DWORD err = GetLastError();
    ResolveTargets();
    PatchModule((HMODULE)data->base);
    SetLastError(err);
}

static void WatchForNewModules() {
    auto reg = (RegisterDllNotify)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
    PVOID cookie;
    if (reg) reg(0, OnDllEvent, nullptr, &cookie);
}

// Records where a crash happened. First-chance, so the program may still handle it.
static LONG g_faults;
static LONG CALLBACK LogFault(EXCEPTION_POINTERS* e) {
    DWORD code = e->ExceptionRecord->ExceptionCode;
    if ((code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
         code == EXCEPTION_PRIV_INSTRUCTION || code == 0xC0000409 || code == 0xC0000374) &&
        InterlockedIncrement(&g_faults) <= 20) {
        void* at = e->ExceptionRecord->ExceptionAddress;
        HMODULE m = nullptr;
        wchar_t module[MAX_PATH] = L"(no module)";
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)at, &m))
            GetModuleFileNameW(m, module, MAX_PATH);
        LogCrash(L"fault 0x%08X at %s +0x%IX [tid %lu]",
                 code, module, (size_t)((BYTE*)at - (BYTE*)m), GetCurrentThreadId());
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// Registered first (ahead of the program's own crash reporter), so we record the fault
// location before that reporter terminates the process. Re-asserted below.
static PVOID g_veh;

// BryanCAD/Autodesk CER registers its own vectored handler and tears the process down
// without letting later handlers run. When we are injected at birth we may load before
// CER, so it ends up ahead of us. Re-prepend ourselves over the first several seconds so
// we are first in line by the time the crash happens.
static DWORD WINAPI ReassertFaultHandler(LPVOID) {
    for (int i = 0; i < 12; i++) {
        Sleep(1000);
        PVOID prev = g_veh;
        g_veh = AddVectoredExceptionHandler(1, LogFault);
        if (prev) RemoveVectoredExceptionHandler(prev);
    }
    return 0;
}

static void StartLog() {
    wchar_t exe[MAX_PATH] = L"?";
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    Log(L"hooks loaded into %s", exe);
    g_veh = AddVectoredExceptionHandler(1, LogFault);
    HANDLE t = CreateThread(nullptr, 0, ReassertFaultHandler, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        GetModuleFileNameW(hModule, g_selfPath, MAX_PATH);
        StartLog();
        // Admins, SYSTEM and the owner may flip it; GoOffline signals it to release us.
        wchar_t name[64];
        swprintf_s(name, L"Global\\GoOffline.online.%lu", GetCurrentProcessId());
        SECURITY_ATTRIBUTES sa{ sizeof(sa) };
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;OW)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr);
        g_online = CreateEventW(&sa, TRUE, FALSE, name);
        LocalFree(sa.lpSecurityDescriptor);
        // Never unload: patched imports and the loader callback point into this DLL.
        HMODULE pinned;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           (LPCWSTR)hModule, &pinned);
        // Delay-imported targets must be resolvable before their first use.
        const wchar_t* preload[] = { L"dnsapi.dll", L"iphlpapi.dll" };
        for (auto dll : preload)
            LoadLibraryExW(dll, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        WatchForNewModules();
        PatchAllModules();
    }
    return TRUE;
}
