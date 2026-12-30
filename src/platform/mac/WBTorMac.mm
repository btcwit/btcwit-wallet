//
//  WBTorMac.mm -- macOS managed Tor process manager (posix_spawn + graceful SIGTERM + local 9050/9150 probe)
//
#include "shell/WBTorManager.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Net/Base/DNet.h"
#include "Net/Socket/DTCP.h"
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace
{
static DMutexLock g_torLock;
static pid_t g_torPid = 0;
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

#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdlib.h>

static DBool _IsSafeTorMacPath(DCStr path)
{
    if (!path || path[0] != '/' || DStdLib::strstr(path, "..") != NULL) return false;
    const DInt32 len = (DInt32)DStdLib::strlen(path);
    if (len < 4 || len > 1024) return false;
    // Resolve symlinks (e.g. Homebrew /opt/homebrew/bin/tor -> ../Cellar/tor/.../bin/tor)
    char resolved[PATH_MAX];
    if (!realpath(path, resolved)) return false;
    const DInt32 rlen = (DInt32)DStdLib::strlen(resolved);
    DCStr base = resolved + rlen;
    while (base > resolved && base[-1] != '/')
        --base;
    if (DStdLib::strcmp(base, "tor") != 0) return false;
    struct stat st;
    if (stat(resolved, &st) != 0) return false;
    if (!S_ISREG(st.st_mode)) return false;
    if ((st.st_mode & (S_IWOTH | S_ISUID | S_ISGID)) != 0) return false;
    return access(resolved, X_OK) == 0;
}

static DBool _FindLocalTorBinary(DStringA& outPath)
{
    outPath.Empty();
    {
        DMutexLockGuard g(g_torLock);
        if (!g_customBinPath.IsEmpty() && _IsSafeTorMacPath(g_customBinPath.GetStr()))
        {
            outPath = g_customBinPath;
            return true;
        }
    }
    // Check inside .app/Contents/{Resources,MacOS}/tor/tor first
    {
        char exeBuf[PATH_MAX];
        uint32_t exeSz = (uint32_t)sizeof(exeBuf);
        if (_NSGetExecutablePath(exeBuf, &exeSz) == 0)
        {
            char exeReal[PATH_MAX];
            if (realpath(exeBuf, exeReal))
            {
                DStringA exeDir(exeReal);
                const DInt32 sl = exeDir.ReverseFind('/');
                if (sl > 0)
                {
                    exeDir = exeDir.Left(sl);
                    DStringA c1 = exeDir + "/tor/tor";
                    if (_IsSafeTorMacPath(c1.GetStr())) { outPath = c1; return true; }
                    DStringA c2 = exeDir + "/../Resources/tor/tor";
                    if (_IsSafeTorMacPath(c2.GetStr())) { outPath = c2; return true; }
                }
            }
        }
    }
    static const char* kCandidates[] = {
        "/opt/homebrew/bin/tor",
        "/usr/local/bin/tor",
        "/Applications/Tor Browser.app/Contents/MacOS/Tor/tor",
    };
    for (DInt32 i = 0; i < 3; ++i)
    {
        if (_IsSafeTorMacPath(kCandidates[i]))
        {
            outPath = kCandidates[i];
            return true;
        }
    }
    return false;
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
    if (!_IsSafeTorMacPath(path))
    {
        if (errOut) *errOut = "Invalid path: please select an executable local tor binary";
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
    DStringA bin;
    if (_FindLocalTorBinary(bin))
    {
        st.binaryFound = true;
        st.binaryPath = bin;
    }

    {
        DMutexLockGuard g(g_torLock);
        if (g_torPid > 0)
        {
            int wstatus = 0;
            if (waitpid(g_torPid, &wstatus, WNOHANG) == 0 && g_managedPort > 0)
            {
                st.running = true;
                st.managedByUs = true;
                st.socksPort = g_managedPort;
                st.socksProxyUrl = "socks5h://127.0.0.1:19050";
                st.modeLabel = "Managed Tor";
                st.message = "BTCWit Wallet managed Tor is running (127.0.0.1:19050)";
                return st;
            }
            if (waitpid(g_torPid, &wstatus, WNOHANG) != 0)
            {
                g_torPid = 0;
                g_managedPort = 0;
            }
        }
    }

    if (_ProbeLocalPort(kManagedSocksPort))
    {
        st.running = true;
        st.socksPort = kManagedSocksPort;
        st.socksProxyUrl = "socks5h://127.0.0.1:19050";
        st.modeLabel = "Local Tor (19050)";
        st.message = "Attached to existing local Tor SOCKS5 daemon (127.0.0.1:19050)";
        return st;
    }

    if (_ProbeLocalPort(9050u))
    {
        st.running = true;
        st.socksPort = 9050u;
        st.socksProxyUrl = "socks5h://127.0.0.1:9050";
        st.modeLabel = "System Tor (9050)";
        st.message = "Detected local system Tor daemon (127.0.0.1:9050)";
        return st;
    }
    if (_ProbeLocalPort(9150u))
    {
        st.running = true;
        st.socksPort = 9150u;
        st.socksProxyUrl = "socks5h://127.0.0.1:9150";
        st.modeLabel = "Tor Browser (9150)";
        st.message = "Detected local Tor Browser SOCKS5 port (127.0.0.1:9150)";
        return st;
    }

    st.modeLabel = st.binaryFound ? "Ready (Not Started)" : "Tor Not Installed";
    st.message = st.binaryFound ? "Local tor binary found; click to start managed Tor routing"
                                : "Install tor via Homebrew (brew install tor) or launch Tor Browser";
    return st;
}

DBool WBTorManager::StartOrAttach(DCStr dataDir, WBTorStatus& outStatus, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    outStatus = GetStatus();
    if (outStatus.running) return true;

    DStringA bin;
    if (!_FindLocalTorBinary(bin) || !dataDir || !dataDir[0])
    {
        if (errOut) *errOut = "No running local Tor detected and tor executable not found";
        return false;
    }
    // Ensure parent directory exists before creating tor_data directory
    {
        DStringA parent(dataDir);
        const DInt32 sl = parent.ReverseFind('/');
        if (sl > 0)
        {
            parent = parent.Left(sl);
            mkdir(parent.GetStr(), 0700);
        }
    }
    mkdir(dataDir, 0700);

    DStringA dirCopy(dataDir);
    char* argv[] = { (char*)bin.GetStr(),
                     (char*)"--SocksPort",
                     (char*)"127.0.0.1:19050",
                     (char*)"--DataDirectory",
                     (char*)dirCopy.GetStr(),
                     (char*)"--AvoidDiskWrites",
                     (char*)"1",
                     NULL };
    pid_t spawnedPid = 0;
    {
        DMutexLockGuard g(g_torLock);
        if (g_torPid > 0)
        {
            int wst = 0;
            if (waitpid(g_torPid, &wst, WNOHANG) != 0)
            {
                g_torPid = 0;
                g_managedPort = 0;
            }
        }
        if (g_torPid <= 0)
        {
            posix_spawn_file_actions_t fa;
            posix_spawnattr_t attr;
            posix_spawn_file_actions_init(&fa);
            posix_spawnattr_init(&attr);
            posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
            posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
            posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
            short flags = POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP;
            posix_spawnattr_setflags(&attr, flags);
            posix_spawnattr_setpgroup(&attr, 0);

            pid_t pid = 0;
            const int rc = posix_spawn(&pid, bin.GetStr(), &fa, &attr, argv, environ);
            posix_spawn_file_actions_destroy(&fa);
            posix_spawnattr_destroy(&attr);
            if (rc != 0 || pid <= 0)
            {
                if (errOut) *errOut = "Failed to start managed Tor process";
                return false;
            }
            g_torPid = pid;
            g_managedPort = 0;
            spawnedPid = pid;
        }
        else
        {
            spawnedPid = g_torPid;
        }
    }
    DBool listening = false;
    for (DInt32 w = 0; w < 20; ++w)
    {
        if (_ProbeLocalPort(kManagedSocksPort))
        {
            listening = true;
            break;
        }
        {
            DMutexLockGuard g(g_torLock);
            int wst = 0;
            if (g_torPid <= 0 || g_torPid != spawnedPid || waitpid(g_torPid, &wst, WNOHANG) != 0) break;
        }
        usleep(400000);
    }
    if (!listening)
    {
        StopManaged();
        if (errOut) *errOut = "Managed Tor startup timed out";
        return false;
    }
    {
        DMutexLockGuard g(g_torLock);
        if (g_torPid > 0) g_managedPort = kManagedSocksPort;
    }
    outStatus = GetStatus();
    return outStatus.running;
}

DVoid WBTorManager::StopManaged()
{
    DMutexLockGuard g(g_torLock);
    if (g_torPid > 0)
    {
        kill(g_torPid, SIGTERM);
        int st = 0;
        DBool exited = false;
        for (DInt32 i = 0; i < 10; ++i)
        {
            if (waitpid(g_torPid, &st, WNOHANG) > 0)
            {
                exited = true;
                break;
            }
            usleep(100000);
        }
        if (!exited)
        {
            kill(g_torPid, SIGKILL);
            waitpid(g_torPid, &st, 0);
        }
        g_torPid = 0;
        g_managedPort = 0;
    }
}
