//
//  WBTorWin.cpp -- Windows managed Tor process manager (CreateProcessW + JobObject auto-cleanup + local 9050/9150 probe)
//
#include "shell/WBTorManager.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Net/Base/DNet.h"
#include "Net/Socket/DTCP.h"
#include <windows.h>

namespace
{
static DMutexLock g_torLock;
static HANDLE g_torProc = NULL;
static HANDLE g_torJob = NULL;
static DUInt16 g_managedPort = 0;
static DStringA g_customBinPath;

static const DUInt16 kManagedSocksPort = 19050u;

static DBool _ProbeLocalPort(DUInt16 port)
{
    DNet::Init();
    DTCPClient cli;
    if (!cli.SyncConnectPlain(DStringA("127.0.0.1"), port, 350u)) return false;
    cli.Close();
    return true;
}

static DStringA _WideToUtf8(const wchar_t* ws)
{
    if (!ws || !ws[0]) return DStringA();
    const int need = ::WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
    if (need <= 1 || need > 4096) return DStringA();
    DBuffer buf((DUInt32)need);
    if (buf.GetSize() != (DUInt32)need) return DStringA();
    const int wrote = ::WideCharToMultiByte(CP_UTF8, 0, ws, -1, (LPSTR)buf.GetBuf(), need, NULL, NULL);
    if (wrote <= 1) return DStringA();
    return DStringA((DCStr)buf.GetBuf(), wrote - 1);
}

static DBool _Utf8ToWide(DCStr s, wchar_t* out, DInt32 cap)
{
    if (!s || !out || cap <= 1) return false;
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap);
    return n > 0 && n < cap;
}

static DBool _FileExistsW(const wchar_t* path)
{
    if (!path || !path[0]) return false;
    const DWORD attr = ::GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES) &&
           ((attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0);
}

static DBool _IsSafeTorExePath(DCStr utf8Path, wchar_t outW[MAX_PATH])
{
    if (!utf8Path || !utf8Path[0]) return false;
    // Block UNC, network paths, and path traversal
    if ((utf8Path[0] == '\\' && utf8Path[1] == '\\') || (utf8Path[0] == '/' && utf8Path[1] == '/') ||
        DStdLib::strstr(utf8Path, "://") != NULL || DStdLib::strstr(utf8Path, "..") != NULL)
    {
        return false;
    }
    const DInt32 len = (DInt32)DStdLib::strlen(utf8Path);
    if (len < 7 || len >= MAX_PATH) return false;
    // Strictly require filename to be tor.exe (case-insensitive)
    DCStr base = utf8Path + len;
    while (base > utf8Path && base[-1] != '\\' && base[-1] != '/')
        --base;
    static const char kWant[] = "tor.exe";
    if ((DInt32)DStdLib::strlen(base) != 7) return false;
    for (DInt32 i = 0; i < 7; ++i)
    {
        char c = base[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c != kWant[i]) return false;
    }
    if (!_Utf8ToWide(utf8Path, outW, MAX_PATH)) return false;
    return _FileExistsW(outW);
}

static DBool _FindLocalTorBinaryW(wchar_t outPath[MAX_PATH])
{
    outPath[0] = 0;
    {
        DMutexLockGuard g(g_torLock);
        if (!g_customBinPath.IsEmpty() && _IsSafeTorExePath(g_customBinPath.GetStr(), outPath)) return true;
    }
    wchar_t exePath[MAX_PATH];
    const DWORD n = ::GetModuleFileNameW(NULL, exePath, MAX_PATH);
    if (n > 0 && n < MAX_PATH)
    {
        wchar_t* slash = NULL;
        for (DWORD i = 0; i < n; ++i)
        {
            if (exePath[i] == L'\\' || exePath[i] == L'/') slash = exePath + i;
        }
        if (slash)
        {
            const DSizeT dirLen = (DSizeT)(slash - exePath);
            static const wchar_t* kRelCandidates[] = { L"\\tor\\tor.exe", L"\\tor.exe", L"\\Tor\\tor.exe" };
            for (DInt32 c = 0; c < 3; ++c)
            {
                const DSizeT rLen = (DSizeT)lstrlenW(kRelCandidates[c]);
                if (dirLen + rLen + 1 < MAX_PATH)
                {
                    DStdLib::memcpy(outPath, exePath, dirLen * sizeof(wchar_t));
                    DStdLib::memcpy(outPath + dirLen, kRelCandidates[c], (rLen + 1) * sizeof(wchar_t));
                    if (_FileExistsW(outPath)) return true;
                }
            }
        }
    }

    static const wchar_t* kFixedCandidates[] = {
        L"C:\\Program Files\\Tor\\tor.exe",
        L"C:\\Program Files (x86)\\Tor\\tor.exe",
        L"C:\\Tor\\tor.exe",
    };
    for (DInt32 i = 0; i < 3; ++i)
    {
        if (_FileExistsW(kFixedCandidates[i]))
        {
            lstrcpynW(outPath, kFixedCandidates[i], MAX_PATH);
            return true;
        }
    }

    wchar_t localApp[MAX_PATH];
    const DWORD la = ::GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH);
    if (la > 0 && la < MAX_PATH - 64)
    {
        lstrcpynW(outPath, localApp, MAX_PATH);
        lstrcatW(outPath, L"\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe");
        if (_FileExistsW(outPath)) return true;
    }
    wchar_t userProf[MAX_PATH];
    const DWORD up = ::GetEnvironmentVariableW(L"USERPROFILE", userProf, MAX_PATH);
    if (up > 0 && up < MAX_PATH - 80)
    {
        lstrcpynW(outPath, userProf, MAX_PATH);
        lstrcatW(outPath, L"\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe");
        if (_FileExistsW(outPath)) return true;
    }
    outPath[0] = 0;
    return false;
}

static DBool _IsManagedRunningLocked()
{
    if (!g_torProc) return false;
    DWORD code = 0;
    if (!::GetExitCodeProcess(g_torProc, &code) || code != STILL_ACTIVE)
    {
        ::CloseHandle(g_torProc);
        g_torProc = NULL;
        if (g_torJob)
        {
            ::CloseHandle(g_torJob);
            g_torJob = NULL;
        }
        g_managedPort = 0;
        return false;
    }
    return true;
}
}  // namespace

DBool WBTorManager::SetCustomBinaryPath(DCStr path, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (!path || !path[0])
    {
        DMutexLockGuard g(g_torLock);
        g_customBinPath.Empty();
        return true;
    }
    wchar_t checkedW[MAX_PATH];
    if (!_IsSafeTorExePath(path, checkedW))
    {
        if (errOut) *errOut = "Invalid path: please select an existing local tor.exe executable (UNC network paths are not allowed)";
        return false;
    }
    DMutexLockGuard g(g_torLock);
    g_customBinPath = path;
    return true;
}

DStringA WBTorManager::GetCustomBinaryPath()
{
    DMutexLockGuard g(g_torLock);
    return g_customBinPath;
}

WBTorStatus WBTorManager::GetStatus()
{
    WBTorStatus st;
    wchar_t binW[MAX_PATH];
    if (_FindLocalTorBinaryW(binW))
    {
        st.binaryFound = true;
        st.binaryPath = _WideToUtf8(binW);
    }

    {
        DMutexLockGuard g(g_torLock);
        if (_IsManagedRunningLocked() && g_managedPort > 0)
        {
            st.running = true;
            st.managedByUs = true;
            st.socksPort = g_managedPort;
            DChar u[64];
            DStdLib::snprintf(u, (DInt32)sizeof(u), "socks5h://127.0.0.1:%u", (unsigned)g_managedPort);
            st.socksProxyUrl = u;
            st.modeLabel = "Managed Tor";
            st.message = "BTCWit Wallet managed Tor is running; all network traffic routes automatically through Tor SOCKS5";
            return st;
        }
    }

    if (_ProbeLocalPort(9050u))
    {
        st.running = true;
        st.managedByUs = false;
        st.socksPort = 9050u;
        st.socksProxyUrl = "socks5h://127.0.0.1:9050";
        st.modeLabel = "System Tor (9050)";
        st.message = "Detected local system Tor daemon (127.0.0.1:9050)";
        return st;
    }
    if (_ProbeLocalPort(9150u))
    {
        st.running = true;
        st.managedByUs = false;
        st.socksPort = 9150u;
        st.socksProxyUrl = "socks5h://127.0.0.1:9150";
        st.modeLabel = "Tor Browser (9150)";
        st.message = "Detected local Tor Browser SOCKS5 port (127.0.0.1:9150)";
        return st;
    }

    st.modeLabel = st.binaryFound ? "Ready (Not Started)" : "Tor Not Installed";
    st.message = st.binaryFound ? "Local tor.exe found; click to launch isolated managed Tor routing"
                                : "No running Tor or tor.exe detected (place tor.exe from Tor Expert Bundle into the "
                                  "tor/ subfolder, or start Tor Browser first)";
    return st;
}

DBool WBTorManager::StartOrAttach(DCStr dataDir, WBTorStatus& outStatus, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    outStatus = GetStatus();
    if (outStatus.running) return true;

    wchar_t binW[MAX_PATH];
    if (!_FindLocalTorBinaryW(binW))
    {
        if (errOut)
        {
            *errOut =
                "No running local Tor (9050/9150) detected and tor.exe not found: place tor.exe from Tor Expert Bundle "
                "into tor/tor.exe, or launch Tor Browser and retry";
        }
        return false;
    }

    wchar_t dataDirW[MAX_PATH];
    DStdLib::memset(dataDirW, 0, sizeof(dataDirW));
    if (!dataDir || !dataDir[0] || !_Utf8ToWide(dataDir, dataDirW, MAX_PATH))
    {
        if (errOut) *errOut = "Invalid isolated Tor DataDirectory path";
        return false;
    }
    // Strip trailing slashes and reject embedded quotes to prevent Windows CreateProcessW quote-escaping injection
    DInt32 dLen = (DInt32)lstrlenW(dataDirW);
    while (dLen > 0 && (dataDirW[dLen - 1] == L'\\' || dataDirW[dLen - 1] == L'/'))
    {
        dataDirW[--dLen] = 0;
    }
    if (dLen <= 0 || dataDirW[dLen - 1] == L':')
    {
        if (errOut) *errOut = "Invalid isolated Tor DataDirectory path";
        return false;
    }
    for (DInt32 i = 0; i < dLen; ++i)
    {
        if (dataDirW[i] == L'"')
        {
            if (errOut) *errOut = "Isolated Tor DataDirectory path contains illegal quotes";
            return false;
        }
    }
    for (DInt32 i = 0; binW[i] != 0; ++i)
    {
        if (binW[i] == L'"')
        {
            if (errOut) *errOut = "Tor executable path contains illegal quotes";
            return false;
        }
    }
    // Ensure parent directory exists before creating tor_data directory
    {
        wchar_t parentW[512];
        lstrcpynW(parentW, dataDirW, 512);
        int lastSep = -1;
        for (int i = 0; parentW[i] != 0; ++i)
        {
            if (parentW[i] == L'\\' || parentW[i] == L'/') lastSep = i;
        }
        if (lastSep > 2)
        {
            parentW[lastSep] = 0;
            ::CreateDirectoryW(parentW, NULL);
        }
    }
    ::CreateDirectoryW(dataDirW, NULL);

    // Launch verified local tor.exe directly via CreateProcessW (CREATE_SUSPENDED -> bind Job Object -> ResumeThread)
    wchar_t cmdLine[1024];
    cmdLine[0] = 0;
    lstrcpynW(cmdLine, L"\"", 1024);
    lstrcatW(cmdLine, binW);
    lstrcatW(cmdLine, L"\" --SocksPort 127.0.0.1:19050 --DataDirectory \"");
    lstrcatW(cmdLine, dataDirW);
    lstrcatW(cmdLine, L"\" --AvoidDiskWrites 1");

    HANDLE waitProc = NULL;
    {
        DMutexLockGuard g(g_torLock);
        if (_IsManagedRunningLocked() && g_managedPort > 0)
        {
            // A concurrent call already started managed Tor
            waitProc = g_torProc;
        }
        else
        {
            if (g_torProc)
            {
                ::CloseHandle(g_torProc);
                g_torProc = NULL;
            }
            if (g_torJob)
            {
                ::CloseHandle(g_torJob);
                g_torJob = NULL;
            }

            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            DStdLib::memset(&si, 0, sizeof(si));
            DStdLib::memset(&pi, 0, sizeof(pi));
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;

            if (!::CreateProcessW(binW, cmdLine, NULL, NULL, FALSE,
                                  CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED, NULL, NULL, &si, &pi))
            {
                if (errOut) *errOut = "Failed to start local managed tor.exe process";
                return false;
            }

            // Bind Windows Job Object (KILL_ON_JOB_CLOSE) BEFORE resuming so no orphan can survive a crash
            HANDLE job = ::CreateJobObjectW(NULL, NULL);
            if (job)
            {
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
                DStdLib::memset(&jeli, 0, sizeof(jeli));
                jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                ::SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
                ::AssignProcessToJobObject(job, pi.hProcess);
            }
            ::ResumeThread(pi.hThread);
            ::CloseHandle(pi.hThread);

            g_torProc = pi.hProcess;
            g_torJob = job;
            g_managedPort = 0;  // Published only once port 19050 is confirmed listening
            waitProc = g_torProc;
        }
    }

    // Wait for managed Tor to listen on local port 19050 (up to 8 seconds), exiting early if process dies or stops
    DBool listening = false;
    for (DInt32 wait = 0; wait < 20; ++wait)
    {
        if (_ProbeLocalPort(kManagedSocksPort))
        {
            listening = true;
            break;
        }
        {
            DMutexLockGuard g(g_torLock);
            if (!g_torProc || g_torProc != waitProc || !_IsManagedRunningLocked()) break;
        }
        ::Sleep(400);
    }
    if (!listening)
    {
        StopManaged();
        if (errOut) *errOut = "Managed Tor process failed to listen on local SOCKS5 port 19050 within 8 seconds";
        return false;
    }
    {
        DMutexLockGuard g(g_torLock);
        if (g_torProc && _IsManagedRunningLocked()) g_managedPort = kManagedSocksPort;
    }

    outStatus = GetStatus();
    return outStatus.running;
}

DVoid WBTorManager::StopManaged()
{
    DMutexLockGuard g(g_torLock);
    if (g_torProc)
    {
        ::TerminateProcess(g_torProc, 0);
        ::WaitForSingleObject(g_torProc, 2000);
        ::CloseHandle(g_torProc);
        g_torProc = NULL;
    }
    if (g_torJob)
    {
        ::CloseHandle(g_torJob);
        g_torJob = NULL;
    }
    g_managedPort = 0;
}
