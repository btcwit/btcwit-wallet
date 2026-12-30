//
//  DAPI_Win.cpp
//
//  DWinAPI: Win32 API 包装 (D_CHECK_* 错误记录 + 时间/睡眠钩子).
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"

#if defined(BUILD_FOR_WINDOWS)


//////////////////////////////////////////////////////////////////////////////
// DWinAPI


// Error API
DWORD DWinAPI::GetLastError()
{
    return ::GetLastError();
}

void DWinAPI::SetLastError(DWORD dwErrCode)
{
    ::SetLastError(dwErrCode);
}

// ws2_32.lib 链接 ::WSAGetLastError 等 winsock 符号; 旧码 pragma 在 DError.cpp,
// 现已收敛到 DAPI 这一层 (DError 已不再 #include <WS2tcpip.h>).
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

int DWinAPI::WSAGetLastError()
{
    return ::WSAGetLastError();
}

DWORD DWinAPI::FormatMessageW(DWORD dwFlags, LPCVOID lpSource, DWORD dwMessageId, DWORD dwLanguageId, LPWSTR lpBuffer,
                              DWORD nSize, va_list* Arguments)
{
    DWORD bRet = ::FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments);
    return bRet;
}


// String API
int DWinAPI::MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCSTR lpMultiByteStr, int cbMultiByte,
                                 LPWSTR lpWideCharStr, int cchWideChar)
{
    int nRet = ::MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
    if (cbMultiByte != 0 && cchWideChar != 0)
    {
        D_CHECK_NOT_ZERO("MultiByteToWideChar", nRet);
    }
    return nRet;
}

int DWinAPI::WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr, int cchWideChar,
                                 LPSTR lpMultiByteStr, int cbMultiByte, LPCSTR lpDefaultChar, LPBOOL lpUsedDefaultChar)
{
    int nRet = ::WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte,
                                     lpDefaultChar, lpUsedDefaultChar);
    if (cchWideChar != 0 && cbMultiByte != 0)
    {
        D_CHECK_NOT_ZERO("WideCharToMultiByte", nRet);
    }
    return nRet;
}

BOOL DWinAPI::IsTextUnicode(CONST VOID* pBuffer, int cb, LPINT lpi)
{
    return ::IsTextUnicode(pBuffer, cb, lpi);
}


//Handle API
BOOL DWinAPI::SetHandleInformation(HANDLE hObject, DWORD dwMask, DWORD dwFlags)
{
    BOOL bOK = ::SetHandleInformation(hObject, dwMask, dwFlags);
    D_CHECK_BOOL("SetHandleInformation", bOK);
    return bOK;
}

BOOL DWinAPI::CreatePipe(PHANDLE hReadPipe, PHANDLE hWritePipe, LPSECURITY_ATTRIBUTES lpPipeAttributes, DWORD nSize)
{
    BOOL bOK = ::CreatePipe(hReadPipe, hWritePipe, lpPipeAttributes, nSize);
    D_CHECK_BOOL("CreatePipe", bOK);
    return bOK;
}

BOOL DWinAPI::GetHandleInformation(HANDLE hObject, LPDWORD lpdwFlags)
{
    BOOL bOK = ::GetHandleInformation(hObject, lpdwFlags);
    D_CHECK_BOOL("GetHandleInformation", bOK);
    return bOK;
}

BOOL DWinAPI::DuplicateHandle(HANDLE hSourceProcessHandle, HANDLE hSourceHandle, HANDLE hTargetProcessHandle,
                              LPHANDLE lpTargetHandle, DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions)
{
    BOOL bOK = ::DuplicateHandle(hSourceProcessHandle, hSourceHandle, hTargetProcessHandle, lpTargetHandle,
                                 dwDesiredAccess, bInheritHandle, dwOptions);
    D_CHECK_BOOL("DuplicateHandle", bOK);
    return bOK;
}

HANDLE DWinAPI::CreateBoundaryDescriptorW(LPCWSTR Name, ULONG Flags)
{
    HANDLE pRet = ::CreateBoundaryDescriptorW(Name, Flags);
    D_CHECK_NOT_NULL("CreateBoundaryDescriptorW", pRet);
    return pRet;
}

VOID DWinAPI::DeleteBoundaryDescriptor(HANDLE BoundaryDescriptor)
{
    ::DeleteBoundaryDescriptor(BoundaryDescriptor);
}

BOOL DWinAPI::AddSIDToBoundaryDescriptor(HANDLE* BoundaryDescriptor, PSID RequiredSid)
{
    BOOL bOK = ::AddSIDToBoundaryDescriptor(BoundaryDescriptor, RequiredSid);
    D_CHECK_BOOL("AddSIDToBoundaryDescriptor", bOK);
    return bOK;
}

HANDLE DWinAPI::CreatePrivateNamespaceW(LPSECURITY_ATTRIBUTES lpPrivateNamespaceAttributes, LPVOID lpBoundaryDescriptor,
                                        LPCWSTR lpAliasPrefix)
{
    HANDLE pRet = ::CreatePrivateNamespaceW(lpPrivateNamespaceAttributes, lpBoundaryDescriptor, lpAliasPrefix);
    D_CHECK_NOT_NULL("CreatePrivateNamespaceW", pRet);
    return pRet;
}

BOOLEAN DWinAPI::ClosePrivateNamespace(HANDLE Handle, ULONG Flags)
{
    BOOLEAN bRet = ::ClosePrivateNamespace(Handle, Flags);
    D_CHECK_NOT_ZERO("ClosePrivateNamespace", bRet);
    return bRet;
}

BOOL DWinAPI::ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR StringSecurityDescriptor,
                                                                   DWORD StringSDRevision,
                                                                   PSECURITY_DESCRIPTOR* SecurityDescriptor,
                                                                   PULONG SecurityDescriptorSize)
{
    BOOL bOK = ::ConvertStringSecurityDescriptorToSecurityDescriptorW(StringSecurityDescriptor, StringSDRevision,
                                                                      SecurityDescriptor, SecurityDescriptorSize);
    D_CHECK_BOOL("ConvertStringSecurityDescriptorToSecurityDescriptor", bOK);
    return bOK;
}


//Process API
VOID DWinAPI::GetStartupInfoW(LPSTARTUPINFO lpStartupInfo)
{
    ::GetStartupInfoW(lpStartupInfo);
}

LPWSTR DWinAPI::GetCommandLineW()
{
    return ::GetCommandLineW();
}

LPWSTR* DWinAPI::CommandLineToArgvW(LPCWSTR lpCmdLine, int* pNumArgs)
{
    LPWSTR* pRet = ::CommandLineToArgvW(lpCmdLine, pNumArgs);
    D_CHECK_NOT_NULL("CommandLineToArgvW", pRet);
    return pRet;
}

LPWCH DWinAPI::GetEnvironmentStringsW()
{
    LPWCH pRet = ::GetEnvironmentStringsW();
    D_CHECK_NOT_NULL("GetEnvironmentStringsW", pRet);
    return pRet;
}

BOOL DWinAPI::FreeEnvironmentStringsW(LPWCH lpszEnvironmentBlock)
{
    BOOL bRet = ::FreeEnvironmentStringsW(lpszEnvironmentBlock);
    D_CHECK_BOOL("FreeEnvironmentStringsW", bRet);
    return bRet;
}

DWORD DWinAPI::GetEnvironmentVariableW(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize)
{
    DWORD nRet = ::GetEnvironmentVariableW(lpName, lpBuffer, nSize);
    if (nRet == 0 && ::GetLastError() != ERROR_ENVVAR_NOT_FOUND && ::GetLastError() != NO_ERROR)
    {
        D_CHECK_LOG_FAIL("GetEnvironmentVariableW");
    }
    return nRet;
}

DWORD DWinAPI::ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize)
{
    DWORD nRet = ::ExpandEnvironmentStringsW(lpSrc, lpDst, nSize);
    D_CHECK_NOT_ZERO("ExpandEnvironmentStringsW", nRet);
    return nRet;
}

BOOL DWinAPI::SetEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpValue)
{
    BOOL bRet = ::SetEnvironmentVariableW(lpName, lpValue);
    D_CHECK_BOOL("SetEnvironmentVariableW", bRet);
    return bRet;
}

UINT DWinAPI::SetErrorMode(UINT uMode)
{
    return ::SetErrorMode(uMode);
}

BOOL DWinAPI::SetThreadErrorMode(DWORD dwNewMode, LPDWORD lpOldMode)
{
    BOOL bOK = ::SetThreadErrorMode(dwNewMode, lpOldMode);
    D_CHECK_BOOL("SetThreadErrorMode", bOK);
    return bOK;
}

// 卷信息 (DVolume 用)。纯转发 —— 失败 (空光驱 / 断开的网络盘) 是预期结果之一, 不记错误日志。
UINT DWinAPI::GetDriveTypeW(LPCWSTR lpRootPathName)
{
    return ::GetDriveTypeW(lpRootPathName);
}

DWORD DWinAPI::GetLogicalDrives()
{
    return ::GetLogicalDrives();
}

BOOL DWinAPI::GetDiskFreeSpaceExW(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller,
                                  PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes)
{
    return ::GetDiskFreeSpaceExW(lpDirectoryName, lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes,
                                 lpTotalNumberOfFreeBytes);
}

BOOL DWinAPI::GetVolumeInformationW(LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
                                    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
                                    LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize)
{
    return ::GetVolumeInformationW(lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize, lpVolumeSerialNumber,
                                   lpMaximumComponentLength, lpFileSystemFlags, lpFileSystemNameBuffer,
                                   nFileSystemNameSize);
}

BOOL DWinAPI::GetVolumePathNameW(LPCWSTR lpszFileName, LPWSTR lpszVolumePathName, DWORD cchBufferLength)
{
    return ::GetVolumePathNameW(lpszFileName, lpszVolumePathName, cchBufferLength);
}

UINT DWinAPI::GetSystemWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize)
{
    return ::GetSystemWindowsDirectoryW(lpBuffer, uSize);
}

DWORD DWinAPI::GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer)
{
    DWORD nRet = ::GetCurrentDirectoryW(nBufferLength, lpBuffer);
    D_CHECK_NOT_ZERO("GetCurrentDirectoryW", nRet);
    return nRet;
}

BOOL DWinAPI::SetCurrentDirectoryW(LPCWSTR lpPathName)
{
    BOOL bRet = ::SetCurrentDirectoryW(lpPathName);
    D_CHECK_BOOL("SetCurrentDirectoryW", bRet);
    return bRet;
}

DWORD DWinAPI::GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart)
{
    DWORD nRet = ::GetFullPathNameW(lpFileName, nBufferLength, lpBuffer, lpFilePart);
    D_CHECK_NOT_ZERO("GetFullPathNameW", nRet);
    return nRet;
}

BOOL DWinAPI::VerifyVersionInfoW(LPOSVERSIONINFOEX lpVersionInfo, DWORD dwTypeMask, DWORDLONG dwlConditionMask)
{
    BOOL bRet = ::VerifyVersionInfoW(lpVersionInfo, dwTypeMask, dwlConditionMask);
    D_CHECK_BOOL("VerifyVersionInfoW", bRet);
    return bRet;
}


BOOL DWinAPI::CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes,
                             LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags,
                             LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFO lpStartupInfo,
                             LPPROCESS_INFORMATION lpProcessInformation)
{
    BOOL bRet =
        ::CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes, bInheritHandles,
                         dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    D_CHECK_BOOL("CreateProcessW", bRet);
    return bRet;
}

BOOL DWinAPI::InitializeProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList, DWORD dwAttributeCount,
                                                DWORD dwFlags, PSIZE_T lpSize)
{
    BOOL bRet = ::InitializeProcThreadAttributeList(lpAttributeList, dwAttributeCount, dwFlags, lpSize);
    if (!bRet && ::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        D_CHECK_LOG_FAIL("InitializeProcThreadAttributeList");
    }
    return bRet;
}

BOOL DWinAPI::UpdateProcThreadAttribute(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList, DWORD dwFlags,
                                        DWORD_PTR Attribute, PVOID lpValue, SIZE_T cbSize, PVOID lpPreviousValue,
                                        PSIZE_T lpReturnSize)
{
    BOOL bRet = ::UpdateProcThreadAttribute(lpAttributeList, dwFlags, Attribute, lpValue, cbSize, lpPreviousValue,
                                            lpReturnSize);
    D_CHECK_BOOL("UpdateProcThreadAttribute", bRet);
    return bRet;
}

VOID DWinAPI::DeleteProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList)
{
    ::DeleteProcThreadAttributeList(lpAttributeList);
}

VOID DWinAPI::ExitProcess(UINT uExitCode)
{
    ::ExitProcess(uExitCode);
}

// 测试 hooks（与 DUnixAPI 对称）。原子读写避免后台线程并发调用时的 TOCTOU 空函数指针解引用。
static DAtomPtr g_hook_GetSystemTimeAsFileTime;
static DAtomPtr g_hook_GetLocalTime;
static DAtomPtr g_hook_Sleep;
static DAtomPtr g_hook_QueryPerformanceCounter;
static DAtomPtr g_hook_QueryPerformanceFrequency;
static DAtomPtr g_hook_GetTickCount;
static DAtomPtr g_hook_GetTickCount64;

void DWinAPI::SetHook_GetSystemTimeAsFileTime(hook_GetSystemTimeAsFileTime_t h)
{
    DAtomStorePtr(&g_hook_GetSystemTimeAsFileTime, (DVoid*)h);
}
void DWinAPI::SetHook_GetLocalTime(hook_GetLocalTime_t h)
{
    DAtomStorePtr(&g_hook_GetLocalTime, (DVoid*)h);
}
void DWinAPI::SetHook_Sleep(hook_Sleep_t h)
{
    DAtomStorePtr(&g_hook_Sleep, (DVoid*)h);
}
void DWinAPI::SetHook_QueryPerformanceCounter(hook_QueryPerformanceCounter_t h)
{
    DAtomStorePtr(&g_hook_QueryPerformanceCounter, (DVoid*)h);
}
void DWinAPI::SetHook_QueryPerformanceFrequency(hook_QueryPerformanceFrequency_t h)
{
    DAtomStorePtr(&g_hook_QueryPerformanceFrequency, (DVoid*)h);
}
void DWinAPI::SetHook_GetTickCount(hook_GetTickCount_t h)
{
    DAtomStorePtr(&g_hook_GetTickCount, (DVoid*)h);
}
void DWinAPI::SetHook_GetTickCount64(hook_GetTickCount64_t h)
{
    DAtomStorePtr(&g_hook_GetTickCount64, (DVoid*)h);
}
void DWinAPI::ClearAllHooks()
{
    DAtomStorePtr(&g_hook_GetSystemTimeAsFileTime, nullptr);
    DAtomStorePtr(&g_hook_GetLocalTime, nullptr);
    DAtomStorePtr(&g_hook_Sleep, nullptr);
    DAtomStorePtr(&g_hook_QueryPerformanceCounter, nullptr);
    DAtomStorePtr(&g_hook_QueryPerformanceFrequency, nullptr);
    DAtomStorePtr(&g_hook_GetTickCount, nullptr);
    DAtomStorePtr(&g_hook_GetTickCount64, nullptr);
}

// 注: 旧码这里有 UCRT _vsnwprintf_s / _vscwprintf 包装 (#include <stdio.h>),
// 已迁移到 DStdLib 用 Dream native impl (DStrFmt narrow vsprintf + ASCII →
// UTF-16 转换). DAPI.cpp 不再 include <stdio.h>.

VOID DWinAPI::GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime)
{
    hook_GetSystemTimeAsFileTime_t fn = (hook_GetSystemTimeAsFileTime_t)DAtomLoadPtr(&g_hook_GetSystemTimeAsFileTime);
    if (fn)
    {
        fn(lpSystemTimeAsFileTime);
        return;
    }
    ::GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

VOID DWinAPI::GetLocalTime(LPSYSTEMTIME lpSystemTime)
{
    hook_GetLocalTime_t fn = (hook_GetLocalTime_t)DAtomLoadPtr(&g_hook_GetLocalTime);
    if (fn)
    {
        fn(lpSystemTime);
        return;
    }
    ::GetLocalTime(lpSystemTime);
}

BOOL DWinAPI::QueryPerformanceCounter(LARGE_INTEGER* lpPerformanceCount)
{
    hook_QueryPerformanceCounter_t fn = (hook_QueryPerformanceCounter_t)DAtomLoadPtr(&g_hook_QueryPerformanceCounter);
    if (fn) return fn(lpPerformanceCount);
    return ::QueryPerformanceCounter(lpPerformanceCount);
}

BOOL DWinAPI::QueryPerformanceFrequency(LARGE_INTEGER* lpFrequency)
{
    hook_QueryPerformanceFrequency_t fn =
        (hook_QueryPerformanceFrequency_t)DAtomLoadPtr(&g_hook_QueryPerformanceFrequency);
    if (fn) return fn(lpFrequency);
    return ::QueryPerformanceFrequency(lpFrequency);
}

DWORD DWinAPI::GetTickCount()
{
    hook_GetTickCount_t fn = (hook_GetTickCount_t)DAtomLoadPtr(&g_hook_GetTickCount);
    if (fn) return fn();
    DWARNING_SUPPRESS(28159)
    return ::GetTickCount();
    DWARNING_UNSUPPRESS()
}

ULONGLONG DWinAPI::GetTickCount64()
{
    hook_GetTickCount64_t fn = (hook_GetTickCount64_t)DAtomLoadPtr(&g_hook_GetTickCount64);
    if (fn) return fn();
    return ::GetTickCount64();
}

VOID DWinAPI::DebugBreak()
{
    ::DebugBreak();
}

int* DWinAPI::errno_ptr()
{
#if defined(DREAM_NO_CRT)
    // Freestanding: 自带 TLS errno (UCRT 的 ::_errno() 不可用).
    // Win32 TLS 用 __declspec(thread), MSVC + clang-cl 都直接支持.
    // GetLastError 不能直接当 errno (语义不同), Dream 内部统一走 dream_errno
    // 由 DAPI / 上层显式 set.
    static __declspec(thread) int dream_errno = 0;
    return &dream_errno;
#else
    return ::_errno();
#endif
}

BOOL DWinAPI::TerminateProcess(HANDLE hProcess, UINT uExitCode)
{
    BOOL bRet = ::TerminateProcess(hProcess, uExitCode);
    D_CHECK_BOOL("TerminateProcess", bRet);
    return bRet;
}

BOOL DWinAPI::GetExitCodeProcess(HANDLE hProcess, LPDWORD lpExitCode)
{
    BOOL bRet = ::GetExitCodeProcess(hProcess, lpExitCode);
    D_CHECK_BOOL("GetExitCodeProcess", bRet);
    return bRet;
}


BOOL DWinAPI::OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle)
{
    BOOL bRet = ::OpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
    D_CHECK_BOOL("OpenProcessToken", bRet);
    return bRet;
}

BOOL DWinAPI::GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
                                  LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength)
{
    BOOL bRet = ::GetTokenInformation(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength,
                                      ReturnLength);
    if (!bRet && ::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        D_CHECK_LOG_FAIL("GetTokenInformation");
    }
    return bRet;
}

BOOL DWinAPI::CreateWellKnownSid(WELL_KNOWN_SID_TYPE WellKnownSidType, PSID DomainSid, PSID pSid, DWORD* cbSid)
{
    BOOL bRet = ::CreateWellKnownSid(WellKnownSidType, DomainSid, pSid, cbSid);
    D_CHECK_BOOL("CreateWellKnownSid", bRet);
    return bRet;
}

BOOL DWinAPI::CheckTokenMembership(HANDLE TokenHandle, PSID SidToCheck, PBOOL IsMember)
{
    BOOL bRet = ::CheckTokenMembership(TokenHandle, SidToCheck, IsMember);
    D_CHECK_BOOL("CheckTokenMembership", bRet);
    return bRet;
}

HANDLE DWinAPI::GetCurrentProcess()
{
    return ::GetCurrentProcess();
}

DWORD DWinAPI::GetCurrentProcessId()
{
    return ::GetCurrentProcessId();
}

BOOL DWinAPI::ProcessIdToSessionId(DWORD dwProcessId, DWORD* pSessionId)
{
    BOOL bRet = ::ProcessIdToSessionId(dwProcessId, pSessionId);
    D_CHECK_BOOL("ProcessIdToSessionId", bRet);
    return bRet;
}

HANDLE DWinAPI::OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId)
{
    HANDLE hRet = ::OpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId);
    D_CHECK_NOT_NULL("OpenProcess", hRet);
    return hRet;
}

BOOL DWinAPI::GetProcessTimes(HANDLE hProcess, LPFILETIME lpCreationTime, LPFILETIME lpExitTime,
                              LPFILETIME lpKernelTime, LPFILETIME lpUserTime)
{
    BOOL bRet = ::GetProcessTimes(hProcess, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime);
    D_CHECK_BOOL("GetProcessTimes", bRet);
    return bRet;
}

BOOL DWinAPI::GetProcessIoCounters(HANDLE hProcess, PIO_COUNTERS lpIoCounters)
{
    BOOL bRet = ::GetProcessIoCounters(hProcess, lpIoCounters);
    D_CHECK_BOOL("GetProcessIoCounters", bRet);
    return bRet;
}

BOOL DWinAPI::QueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags, LPWSTR lpExeName, PDWORD lpdwSize)
{
    BOOL bRet = ::QueryFullProcessImageNameW(hProcess, dwFlags, lpExeName, lpdwSize);
    D_CHECK_BOOL("QueryFullProcessImageNameW", bRet);
    return bRet;
}

//PSAPI
/*DWORD DWinAPI::K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
{
    DWORD nRet = ::K32GetModuleFileNameExW(hProcess, hModule, lpFilename, nSize);
    D_CHECK_NOT_ZERO("K32GetModuleFileNameExW", nRet);
    return nRet;
}

DWORD DWinAPI::K32GetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize)
{
    DWORD nRet = ::K32GetProcessImageFileNameW(hProcess, lpImageFileName, nSize);
    D_CHECK_NOT_ZERO("K32GetProcessImageFileNameW", nRet);
    return nRet;
}

BOOL DWinAPI::K32EnumProcesses(DWORD* pProcessIds, DWORD cb, DWORD* pBytesReturned)
{
    BOOL bRet = ::K32EnumProcesses(pProcessIds, cb, pBytesReturned);
    D_CHECK_BOOL("K32EnumProcesses", bRet);
    return bRet;
}

BOOL DWinAPI::K32GetProcessMemoryInfo(HANDLE Process, PPROCESS_MEMORY_COUNTERS ppsmemCounters, DWORD cb)
{
    BOOL bOK = ::K32GetProcessMemoryInfo(Process, ppsmemCounters, cb);
    D_CHECK_BOOL("K32GetProcessMemoryInfo", bOK);
    return bOK;
}*/

//Shell API
BOOL DWinAPI::ShellExecuteExW(LPSHELLEXECUTEINFO lpExecInfo)
{
    BOOL bRet = ::ShellExecuteExW(lpExecInfo);
    D_CHECK_BOOL("ShellExecuteExW", bRet);
    return bRet;
}

BOOL DWinAPI::IsUserAnAdmin()
{
    return ::IsUserAnAdmin();
}


//Job API
BOOL DWinAPI::IsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle, PBOOL Result)
{
    BOOL bRet = ::IsProcessInJob(ProcessHandle, JobHandle, Result);
    D_CHECK_BOOL("IsProcessInJob", bRet);
    return bRet;
}

HANDLE DWinAPI::CreateJobObjectW(LPSECURITY_ATTRIBUTES lpJobAttributes, LPCWSTR lpName)
{
    HANDLE hRet = ::CreateJobObjectW(lpJobAttributes, lpName);
    D_CHECK_NOT_NULL("CreateJobObjectW", hRet);
    return hRet;
}

BOOL DWinAPI::SetInformationJobObject(HANDLE hJob, JOBOBJECTINFOCLASS JobObjectInfoClass, LPVOID lpJobObjectInfo,
                                      DWORD cbJobObjectInfoLength)
{
    BOOL bRet = ::SetInformationJobObject(hJob, JobObjectInfoClass, lpJobObjectInfo, cbJobObjectInfoLength);
    D_CHECK_BOOL("SetInformationJobObject", bRet);
    return bRet;
}

BOOL DWinAPI::AssignProcessToJobObject(HANDLE hJob, HANDLE hProcess)
{
    BOOL bRet = ::AssignProcessToJobObject(hJob, hProcess);
    D_CHECK_BOOL("AssignProcessToJobObject", bRet);
    return bRet;
}

HANDLE DWinAPI::OpenJobObjectW(DWORD dwDesiredAccess, BOOL bInheritHandles, LPCWSTR lpName)
{
    HANDLE hRet = ::OpenJobObjectW(dwDesiredAccess, bInheritHandles, lpName);
    D_CHECK_NOT_NULL("OpenJobObjectW", hRet);
    return hRet;
}

BOOL DWinAPI::UserHandleGrantAccess(HANDLE hUserHandle, HANDLE hJob, BOOL bGrant)
{
    BOOL bRet = ::UserHandleGrantAccess(hUserHandle, hJob, bGrant);
    D_CHECK_BOOL("UserHandleGrantAccess", bRet);
    return bRet;
}

BOOL DWinAPI::QueryInformationJobObject(HANDLE hJob, JOBOBJECTINFOCLASS JobObjectInfoClass, LPVOID lpJobObjectInfo,
                                        DWORD cbJobObjectInfoLength, LPDWORD lpReturnLength)
{
    BOOL bRet =
        ::QueryInformationJobObject(hJob, JobObjectInfoClass, lpJobObjectInfo, cbJobObjectInfoLength, lpReturnLength);
    D_CHECK_BOOL("QueryInformationJobObject", bRet);
    return bRet;
}

BOOL DWinAPI::TerminateJobObject(HANDLE hJob, UINT uExitCode)
{
    BOOL bRet = ::TerminateJobObject(hJob, uExitCode);
    D_CHECK_BOOL("TerminateJobObject", bRet);
    return bRet;
}


//Thread API
HANDLE DWinAPI::CreateThread(LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize,
                             LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags,
                             LPDWORD lpThreadId)
{
    HANDLE hRet =
        ::CreateThread(lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter, dwCreationFlags, lpThreadId);
    D_CHECK_NOT_NULL("CreateThread", hRet);
    return hRet;
}

VOID DWinAPI::ExitThread(DWORD dwExitCode)
{
    ::ExitThread(dwExitCode);
}

BOOL DWinAPI::TerminateThread(HANDLE hThread, DWORD dwExitCode)
{
    BOOL bRet = ::TerminateThread(hThread, dwExitCode);
    D_CHECK_BOOL("TerminateThread", bRet);
    return bRet;
}

BOOL DWinAPI::GetExitCodeThread(HANDLE hThread, LPDWORD lpExitCode)
{
    BOOL bRet = ::GetExitCodeThread(hThread, lpExitCode);
    D_CHECK_BOOL("GetExitCodeThread", bRet);
    return bRet;
}

HANDLE DWinAPI::GetCurrentThread()
{
    return ::GetCurrentThread();
}

DWORD DWinAPI::GetCurrentThreadId()
{
    return ::GetCurrentThreadId();
}

BOOL DWinAPI::GetThreadTimes(HANDLE hThread, LPFILETIME lpCreationTime, LPFILETIME lpExitTime, LPFILETIME lpKernelTime,
                             LPFILETIME lpUserTime)
{
    BOOL bRet = ::GetThreadTimes(hThread, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime);
    D_CHECK_BOOL("GetThreadTimes", bRet);
    return bRet;
}

BOOL DWinAPI::GetSystemTimeAdjustment(PDWORD lpTimeAdjustment, PDWORD lpTimeIncrement, PBOOL lpTimeAdjustmentDisabled)
{
    BOOL bRet = ::GetSystemTimeAdjustment(lpTimeAdjustment, lpTimeIncrement, lpTimeAdjustmentDisabled);
    D_CHECK_BOOL("GetSystemTimeAdjustment", bRet);
    return bRet;
}

DWORD DWinAPI::SuspendThread(HANDLE hThread)
{
    DWORD dwRet = ::SuspendThread(hThread);
    D_CHECK_NOT_EQUAL("SuspendThread", dwRet, 0xFFFFFFFF);
    return dwRet;
}

DWORD DWinAPI::ResumeThread(HANDLE hThread)
{
    DWORD dwRet = ::ResumeThread(hThread);
    D_CHECK_NOT_EQUAL("ResumeThread", dwRet, 0xFFFFFFFF);
    return dwRet;
}

BOOL DWinAPI::GetThreadContext(HANDLE hThread, LPCONTEXT lpContext)
{
    BOOL bOK = ::GetThreadContext(hThread, lpContext);
    D_CHECK_BOOL("GetThreadContext", bOK);
    return bOK;
}

VOID DWinAPI::RtlCaptureContext(PCONTEXT ContextRecord)
{
    ::RtlCaptureContext(ContextRecord);
}

VOID DWinAPI::Sleep(DWORD dwMilliseconds)
{
    hook_Sleep_t fn = (hook_Sleep_t)DAtomLoadPtr(&g_hook_Sleep);
    if (fn)
    {
        fn(dwMilliseconds);
        return;
    }
    ::Sleep(dwMilliseconds);
}

BOOL DWinAPI::SwitchToThread()
{
    // 返 FALSE 只表示"当前没有别的就绪线程可切", 不是错误 (GetLastError 也是 0); 之前经 D_CHECK_BOOL 会记一条
    // "SwitchToThread 0:The operation completed successfully" 的假错误日志 (2026-09 Win32 Debug 全量跑时看到).
    return ::SwitchToThread();
}


//User Sync API
void DWinAPI::InitializeCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
    ::InitializeCriticalSection(lpCriticalSection);
}

void DWinAPI::DeleteCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
    ::DeleteCriticalSection(lpCriticalSection);
}

void DWinAPI::EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
    ::EnterCriticalSection(lpCriticalSection);
}

void DWinAPI::LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
    ::LeaveCriticalSection(lpCriticalSection);
}

BOOL DWinAPI::InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount)
{
    BOOL bRet = ::InitializeCriticalSectionAndSpinCount(lpCriticalSection, dwSpinCount);
    D_CHECK_BOOL("InitializeCriticalSectionAndSpinCount", bRet);
    return bRet;
}

DWORD DWinAPI::SetCriticalSectionSpinCount(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount)
{
    return ::SetCriticalSectionSpinCount(lpCriticalSection, dwSpinCount);
}

BOOL DWinAPI::TryEnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection)
{
    return ::TryEnterCriticalSection(lpCriticalSection);
}

VOID DWinAPI::InitializeSRWLock(PSRWLOCK SRWLock)
{
    ::InitializeSRWLock(SRWLock);
}

VOID DWinAPI::AcquireSRWLockExclusive(PSRWLOCK SRWLock)
{
    ::AcquireSRWLockExclusive(SRWLock);
}

BOOLEAN DWinAPI::TryAcquireSRWLockExclusive(PSRWLOCK SRWLock)
{
    // 锁正忙返回 0 属于正常竞争状态, 绝不能记错误日志.
    return ::TryAcquireSRWLockExclusive(SRWLock);
}

VOID DWinAPI::ReleaseSRWLockExclusive(PSRWLOCK SRWLock)
{
    ::ReleaseSRWLockExclusive(SRWLock);
}

VOID DWinAPI::AcquireSRWLockShared(PSRWLOCK SRWLock)
{
    ::AcquireSRWLockShared(SRWLock);
}

BOOLEAN DWinAPI::TryAcquireSRWLockShared(PSRWLOCK SRWLock)
{
    // 锁正忙返回 0 属于正常竞争状态, 绝不能记错误日志.
    return ::TryAcquireSRWLockShared(SRWLock);
}

VOID DWinAPI::ReleaseSRWLockShared(PSRWLOCK SRWLock)
{
    ::ReleaseSRWLockShared(SRWLock);
}

VOID DWinAPI::InitializeConditionVariable(PCONDITION_VARIABLE ConditionVariable)
{
    ::InitializeConditionVariable(ConditionVariable);
}

BOOL DWinAPI::SleepConditionVariableCS(PCONDITION_VARIABLE ConditionVariable, PCRITICAL_SECTION CriticalSection,
                                       DWORD dwMilliseconds)
{
    BOOL bRet = ::SleepConditionVariableCS(ConditionVariable, CriticalSection, dwMilliseconds);
    if (!bRet && ::GetLastError() != ERROR_TIMEOUT)
    {
        D_CHECK_LOG_FAIL("SleepConditionVariableCS");
    }
    return bRet;
}

BOOL DWinAPI::SleepConditionVariableSRW(PCONDITION_VARIABLE ConditionVariable, PSRWLOCK SRWLock, DWORD dwMilliseconds,
                                        ULONG Flags)
{
    BOOL bRet = ::SleepConditionVariableSRW(ConditionVariable, SRWLock, dwMilliseconds, Flags);
    if (!bRet && ::GetLastError() != ERROR_TIMEOUT)
    {
        D_CHECK_LOG_FAIL("SleepConditionVariableSRW");
    }
    return bRet;
}

VOID DWinAPI::WakeConditionVariable(PCONDITION_VARIABLE ConditionVariable)
{
    ::WakeConditionVariable(ConditionVariable);
}

VOID DWinAPI::WakeAllConditionVariable(PCONDITION_VARIABLE ConditionVariable)
{
    ::WakeAllConditionVariable(ConditionVariable);
}


//Kernel Sync API
HANDLE DWinAPI::CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState,
                             LPCWSTR lpName)
{
    HANDLE hRet = ::CreateEventW(lpEventAttributes, bManualReset, bInitialState, lpName);
    D_CHECK_NOT_NULL("CreateEventW", hRet);
    return hRet;
}

HANDLE DWinAPI::CreateEventExW(LPSECURITY_ATTRIBUTES lpEventAttributes, LPCWSTR lpName, DWORD dwFlags,
                               DWORD dwDesiredAccess)
{
    HANDLE hRet = ::CreateEventExW(lpEventAttributes, lpName, dwFlags, dwDesiredAccess);
    D_CHECK_NOT_NULL("CreateEventExW", hRet);
    return hRet;
}

HANDLE DWinAPI::OpenEventW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName)
{
    HANDLE hRet = ::OpenEventW(dwDesiredAccess, bInheritHandle, lpName);
    D_CHECK_NOT_NULL("OpenEventW", hRet);
    return hRet;
}

BOOL DWinAPI::SetEvent(HANDLE hEvent)
{
    BOOL bRet = ::SetEvent(hEvent);
    D_CHECK_BOOL("SetEvent", bRet);
    return bRet;
}

BOOL DWinAPI::ResetEvent(HANDLE hEvent)
{
    BOOL bRet = ::ResetEvent(hEvent);
    D_CHECK_BOOL("ResetEvent", bRet);
    return bRet;
}

BOOL DWinAPI::PulseEvent(HANDLE hEvent)
{
    BOOL bRet = ::PulseEvent(hEvent);
    D_CHECK_BOOL("PulseEvent", bRet);
    return bRet;
}

HANDLE DWinAPI::CreateWaitableTimerW(LPSECURITY_ATTRIBUTES lpTimerAttributes, BOOL bManualReset, LPCWSTR lpTimerName)
{
    HANDLE hRet = ::CreateWaitableTimerW(lpTimerAttributes, bManualReset, lpTimerName);
    D_CHECK_NOT_NULL("CreateWaitableTimerW", hRet);
    return hRet;
}

HANDLE DWinAPI::CreateWaitableTimerExW(LPSECURITY_ATTRIBUTES lpTimerAttributes, LPCWSTR lpTimerName, DWORD dwFlags,
                                       DWORD dwDesiredAccess)
{
    HANDLE hRet = ::CreateWaitableTimerExW(lpTimerAttributes, lpTimerName, dwFlags, dwDesiredAccess);
    D_CHECK_NOT_NULL("CreateWaitableTimerExW", hRet);
    return hRet;
}

BOOL DWinAPI::SetWaitableTimer(HANDLE hTimer, const LARGE_INTEGER* pDueTime, LONG lPeriod,
                               PTIMERAPCROUTINE pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine, BOOL fResume)
{
    BOOL bRet = ::SetWaitableTimer(hTimer, pDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, fResume);
    D_CHECK_BOOL("SetWaitableTimer", bRet);
    return bRet;
}

BOOL DWinAPI::CancelWaitableTimer(HANDLE hTimer)
{
    BOOL bRet = ::CancelWaitableTimer(hTimer);
    D_CHECK_BOOL("CancelWaitableTimer", bRet);
    return bRet;
}

DWORD DWinAPI::WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds)
{
    DWORD dwRet = ::WaitForSingleObject(hHandle, dwMilliseconds);
    D_CHECK_NOT_EQUAL("WaitForSingleObject", dwRet, 0xFFFFFFFF);
    return dwRet;
}

DWORD DWinAPI::WaitForMultipleObjects(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds)
{
    DWORD dwRet = ::WaitForMultipleObjects(nCount, lpHandles, bWaitAll, dwMilliseconds);
    D_CHECK_NOT_EQUAL("WaitForMultipleObjects", dwRet, 0xFFFFFFFF);
    return dwRet;
}

HANDLE DWinAPI::CreateSemaphoreW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount,
                                 LPCWSTR lpName)
{
    HANDLE hRet = ::CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName);
    D_CHECK_NOT_NULL("CreateSemaphoreW", hRet);
    return hRet;
}

HANDLE DWinAPI::CreateSemaphoreExW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount,
                                   LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess)
{
    HANDLE hRet =
        ::CreateSemaphoreExW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName, dwFlags, dwDesiredAccess);
    D_CHECK_NOT_NULL("CreateSemaphoreExW", hRet);
    return hRet;
}

HANDLE DWinAPI::OpenSemaphoreW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName)
{
    HANDLE hRet = ::OpenSemaphoreW(dwDesiredAccess, bInheritHandle, lpName);
    D_CHECK_NOT_NULL("OpenSemaphoreW", hRet);
    return hRet;
}

BOOL DWinAPI::ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount, LPLONG lpPreviousCount)
{
    BOOL bRet = ::ReleaseSemaphore(hSemaphore, lReleaseCount, lpPreviousCount);
    D_CHECK_BOOL("ReleaseSemaphore", bRet);
    return bRet;
}

HANDLE DWinAPI::CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName)
{
    HANDLE hRet = ::CreateMutexW(lpMutexAttributes, bInitialOwner, lpName);
    D_CHECK_NOT_NULL("CreateMutexW", hRet);
    return hRet;
}

HANDLE DWinAPI::CreateMutexExW(LPSECURITY_ATTRIBUTES lpMutexAttributes, LPCWSTR lpName, DWORD dwFlags,
                               DWORD dwDesiredAccess)
{
    HANDLE hRet = ::CreateMutexExW(lpMutexAttributes, lpName, dwFlags, dwDesiredAccess);
    D_CHECK_NOT_NULL("CreateMutexExW", hRet);
    return hRet;
}

HANDLE DWinAPI::OpenMutexW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName)
{
    HANDLE hRet = ::OpenMutexW(dwDesiredAccess, bInheritHandle, lpName);
    D_CHECK_NOT_NULL("OpenMutexW", hRet);
    return hRet;
}

BOOL DWinAPI::ReleaseMutex(HANDLE hMutex)
{
    BOOL bRet = ::ReleaseMutex(hMutex);
    D_CHECK_BOOL("ReleaseMutex", bRet);
    return bRet;
}

DWORD DWinAPI::WaitForInputIdle(HANDLE hProcess, DWORD dwMilliseconds)
{
    DWORD dwRet = ::WaitForInputIdle(hProcess, dwMilliseconds);
    D_CHECK_NOT_EQUAL("WaitForInputIdle", dwRet, WAIT_FAILED);
    return dwRet;
}

DWORD DWinAPI::MsgWaitForMultipleObjects(DWORD nCount, LPHANDLE pHandles, BOOL fWaitAll, DWORD dwMilliseconds,
                                         DWORD dwWakeMask)
{
    DWORD dwRet = ::MsgWaitForMultipleObjects(nCount, pHandles, fWaitAll, dwMilliseconds, dwWakeMask);
    D_CHECK_NOT_EQUAL("MsgWaitForMultipleObjects", dwRet, WAIT_FAILED);
    return dwRet;
}

DWORD DWinAPI::MsgWaitForMultipleObjectsEx(DWORD nCount, const HANDLE* pHandles, DWORD dwMilliseconds, DWORD dwWakeMask,
                                           DWORD dwFlags)
{
    DWORD dwRet = ::MsgWaitForMultipleObjectsEx(nCount, pHandles, dwMilliseconds, dwWakeMask, dwFlags);
    D_CHECK_NOT_EQUAL("MsgWaitForMultipleObjectsEx", dwRet, WAIT_FAILED);
    return dwRet;
}

BOOL DWinAPI::WaitForDebugEvent(LPDEBUG_EVENT lpDebugEvent, DWORD dwMilliseconds)
{
    BOOL bRet = ::WaitForDebugEvent(lpDebugEvent, dwMilliseconds);
    D_CHECK_BOOL("WaitForDebugEvent", bRet);
    return bRet;
}

DWORD DWinAPI::SignalObjectAndWait(HANDLE hObjectToSignal, HANDLE hObjectToWaitOn, DWORD dwMilliseconds,
                                   BOOL bAlertable)
{
    DWORD dwRet = ::SignalObjectAndWait(hObjectToSignal, hObjectToWaitOn, dwMilliseconds, bAlertable);
    D_CHECK_NOT_EQUAL("SignalObjectAndWait", dwRet, WAIT_FAILED);
    return dwRet;
}


//File API
BOOL DWinAPI::SetCommConfig(HANDLE hCommDev, LPCOMMCONFIG lpCC, DWORD dwSize)
{
    BOOL bRet = ::SetCommConfig(hCommDev, lpCC, dwSize);
    D_CHECK_BOOL("SetCommConfig", bRet);
    return bRet;
}

BOOL DWinAPI::SetMailslotInfo(HANDLE hMailslot, DWORD lReadTimeout)
{
    BOOL bRet = ::SetMailslotInfo(hMailslot, lReadTimeout);
    D_CHECK_BOOL("SetMailslotInfo", bRet);
    return bRet;
}

DWORD DWinAPI::GetFileType(HANDLE hFile)
{
    return ::GetFileType(hFile);
}

DWORD DWinAPI::GetCompressedFileSizeW(LPCWSTR lpFileName, LPDWORD lpFileSizeHigh)
{
    DWORD dwRet = ::GetCompressedFileSizeW(lpFileName, lpFileSizeHigh);
    if (dwRet == INVALID_FILE_SIZE && ::GetLastError() != NO_ERROR)
    {
        D_CHECK_LOG_FAIL("GetCompressedFileSizeW");
    }
    return dwRet;
}

HANDLE DWinAPI::CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                            LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
                            DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    HANDLE hFile = ::CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    D_CHECK_HANDLE("CreateFileW", hFile);
    return hFile;
}

HANDLE DWinAPI::CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                            LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
                            DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    HANDLE hFile = ::CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    D_CHECK_HANDLE("CreateFileA", hFile);
    return hFile;
}

BOOL DWinAPI::FlushViewOfFile(LPCVOID lpBaseAddress, SIZE_T dwNumberOfBytesToFlush)
{
    BOOL bOK = ::FlushViewOfFile(lpBaseAddress, dwNumberOfBytesToFlush);
    D_CHECK_BOOL("FlushViewOfFile", bOK);
    return bOK;
}

BOOL DWinAPI::DeleteFileA(LPCSTR lpFileName)
{
    BOOL bOK = ::DeleteFileA(lpFileName);
    D_CHECK_BOOL("DeleteFileA", bOK);
    return bOK;
}

BOOL DWinAPI::DeleteFileW(LPCWSTR lpFileName)
{
    BOOL bOK = ::DeleteFileW(lpFileName);
    D_CHECK_BOOL("DeleteFileW", bOK);
    return bOK;
}

BOOL DWinAPI::MoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName)
{
    BOOL bOK = ::MoveFileA(lpExistingFileName, lpNewFileName);
    D_CHECK_BOOL("MoveFileA", bOK);
    return bOK;
}

BOOL DWinAPI::MoveFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName)
{
    BOOL bOK = ::MoveFileW(lpExistingFileName, lpNewFileName);
    D_CHECK_BOOL("MoveFileW", bOK);
    return bOK;
}

BOOL DWinAPI::MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags)
{
    BOOL bOK = ::MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags);
    D_CHECK_BOOL("MoveFileExW", bOK);
    return bOK;
}

BOOL DWinAPI::FileTimeToLocalFileTime(const FILETIME* lpFileTime, LPFILETIME lpLocalFileTime)
{
    BOOL bOK = ::FileTimeToLocalFileTime(lpFileTime, lpLocalFileTime);
    D_CHECK_BOOL("FileTimeToLocalFileTime", bOK);
    return bOK;
}

BOOL DWinAPI::FileTimeToSystemTime(const FILETIME* lpFileTime, LPSYSTEMTIME lpSystemTime)
{
    BOOL bOK = ::FileTimeToSystemTime(lpFileTime, lpSystemTime);
    D_CHECK_BOOL("FileTimeToSystemTime", bOK);
    return bOK;
}

BOOL DWinAPI::SystemTimeToFileTime(const SYSTEMTIME* lpSystemTime, LPFILETIME lpFileTime)
{
    BOOL bOK = ::SystemTimeToFileTime(lpSystemTime, lpFileTime);
    D_CHECK_BOOL("SystemTimeToFileTime", bOK);
    return bOK;
}

BOOL DWinAPI::SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
                                              const SYSTEMTIME* lpUniversalTime, LPSYSTEMTIME lpLocalTime)
{
    BOOL bOK = ::SystemTimeToTzSpecificLocalTime(lpTimeZoneInformation, lpUniversalTime, lpLocalTime);
    D_CHECK_BOOL("SystemTimeToTzSpecificLocalTime", bOK);
    return bOK;
}

BOOL DWinAPI::TzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
                                              const SYSTEMTIME* lpLocalTime, LPSYSTEMTIME lpUniversalTime)
{
    BOOL bOK = ::TzSpecificLocalTimeToSystemTime(lpTimeZoneInformation, lpLocalTime, lpUniversalTime);
    D_CHECK_BOOL("TzSpecificLocalTimeToSystemTime", bOK);
    return bOK;
}

BOOL DWinAPI::ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead,
                       LPOVERLAPPED lpOverlapped)
{
    BOOL bOK = ::ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);
    if (!bOK)
    {
        DWORD err = ::GetLastError();
        if (err != ERROR_IO_PENDING && err != ERROR_HANDLE_EOF && err != ERROR_BROKEN_PIPE)
        {
            D_CHECK_LOG_FAIL("ReadFile");
        }
    }
    return bOK;
}

BOOL DWinAPI::WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, LPDWORD lpNumberOfBytesWritten,
                        LPOVERLAPPED lpOverlapped)
{
    BOOL bOK = ::WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped);
    if (!bOK && ::GetLastError() != ERROR_IO_PENDING)
    {
        D_CHECK_LOG_FAIL("WriteFile");
    }
    return bOK;
}

BOOL DWinAPI::GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize)
{
    BOOL bOK = ::GetFileSizeEx(hFile, lpFileSize);
    D_CHECK_BOOL("GetFileSizeEx", bOK);
    return bOK;
}

BOOL DWinAPI::SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer,
                               DWORD dwMoveMethod)
{
    BOOL bOK = ::SetFilePointerEx(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
    D_CHECK_BOOL("SetFilePointerEx", bOK);
    return bOK;
}

BOOL DWinAPI::SetEndOfFile(HANDLE hFile)
{
    BOOL bOK = ::SetEndOfFile(hFile);
    D_CHECK_BOOL("SetEndOfFile", bOK);
    return bOK;
}

BOOL DWinAPI::FlushFileBuffers(HANDLE hFile)
{
    BOOL bOK = ::FlushFileBuffers(hFile);
    D_CHECK_BOOL("FlushFileBuffers", bOK);
    return bOK;
}

BOOL DWinAPI::DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer, DWORD nInBufferSize,
                              LPVOID lpOutBuffer, DWORD nOutBufferSize, LPDWORD lpBytesReturned,
                              LPOVERLAPPED lpOverlapped)
{
    BOOL bOK = ::DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize, lpOutBuffer, nOutBufferSize,
                                 lpBytesReturned, lpOverlapped);
    if (!bOK && ::GetLastError() != ERROR_IO_PENDING)
    {
        D_CHECK_LOG_FAIL("DeviceIoControl");
    }
    return bOK;
}

BOOL DWinAPI::CloseHandle(HANDLE hObject)
{
    BOOL bOK = ::CloseHandle(hObject);
    D_CHECK_BOOL("CloseHandle", bOK);
    return bOK;
}

HANDLE DWinAPI::GetStdHandle(DWORD nStdHandle)
{
    HANDLE hHandle = ::GetStdHandle(nStdHandle);
    D_CHECK_HANDLE("GetStdHandle", hHandle);
    return hHandle;
}

BOOL DWinAPI::CancelSynchronousIo(HANDLE hThread)
{
    BOOL bOK = ::CancelSynchronousIo(hThread);
    D_CHECK_BOOL("CancelSynchronousIo", bOK);
    return bOK;
}


//Async I/O API
DWORD DWinAPI::WaitForMultipleObjectsEx(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds,
                                        BOOL bAlertable)
{
    DWORD dwRet = ::WaitForMultipleObjectsEx(nCount, lpHandles, bWaitAll, dwMilliseconds, bAlertable);
    D_CHECK_NOT_EQUAL("WaitForMultipleObjectsEx", dwRet, 0xFFFFFFFF);
    return dwRet;
}

BOOL DWinAPI::CancelIo(HANDLE hFile)
{
    BOOL bOK = ::CancelIo(hFile);
    if (!bOK && ::GetLastError() != ERROR_NOT_FOUND)
    {
        D_CHECK_LOG_FAIL("CancelIo");
    }
    return bOK;
}

BOOL DWinAPI::CancelIoEx(HANDLE hFile, LPOVERLAPPED lpOverlapped)
{
    BOOL bOK = ::CancelIoEx(hFile, lpOverlapped);
    if (!bOK && ::GetLastError() != ERROR_NOT_FOUND)
    {
        D_CHECK_LOG_FAIL("CancelIoEx");
    }
    return bOK;
}

BOOL DWinAPI::SetFileCompletionNotificationModes(HANDLE FileHandle, UCHAR Flags)
{
    BOOL bOK = ::SetFileCompletionNotificationModes(FileHandle, Flags);
    D_CHECK_BOOL("SetFileCompletionNotificationModes", bOK);
    return bOK;
}

BOOL DWinAPI::GetOverlappedResult(HANDLE hFile, LPOVERLAPPED lpOverlapped, LPDWORD lpNumberOfBytesTransferred,
                                  BOOL bWait)
{
    BOOL bOK = ::GetOverlappedResult(hFile, lpOverlapped, lpNumberOfBytesTransferred, bWait);
    if (!bOK)
    {
        DWORD err = ::GetLastError();
        if (err != ERROR_IO_INCOMPLETE && err != ERROR_HANDLE_EOF && err != ERROR_OPERATION_ABORTED)
        {
            D_CHECK_LOG_FAIL("GetOverlappedResult");
        }
    }
    return bOK;
}

BOOL DWinAPI::ReadFileEx(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPOVERLAPPED lpOverlapped,
                         LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    BOOL bOK = ::ReadFileEx(hFile, lpBuffer, nNumberOfBytesToRead, lpOverlapped, lpCompletionRoutine);
    D_CHECK_BOOL("ReadFileEx", bOK);
    return bOK;
}

BOOL DWinAPI::WriteFileEx(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, LPOVERLAPPED lpOverlapped,
                          LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    BOOL bOK = ::WriteFileEx(hFile, lpBuffer, nNumberOfBytesToWrite, lpOverlapped, lpCompletionRoutine);
    D_CHECK_BOOL("WriteFileEx", bOK);
    return bOK;
}

DWORD DWinAPI::QueueUserAPC(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData)
{
    DWORD nRet = ::QueueUserAPC(pfnAPC, hThread, dwData);
    D_CHECK_NOT_ZERO("QueueUserAPC", nRet);
    return nRet;
}

//Thread Pool API
BOOL DWinAPI::TrySubmitThreadpoolCallback(PTP_SIMPLE_CALLBACK pfns, PVOID pv, PTP_CALLBACK_ENVIRON pcbe)
{
    BOOL bOK = ::TrySubmitThreadpoolCallback(pfns, pv, pcbe);
    D_CHECK_BOOL("TrySubmitThreadpoolCallback", bOK);
    return bOK;
}

PTP_WORK DWinAPI::CreateThreadpoolWork(PTP_WORK_CALLBACK pfnwk, PVOID pv, PTP_CALLBACK_ENVIRON pcbe)
{
    PTP_WORK hRet = ::CreateThreadpoolWork(pfnwk, pv, pcbe);
    D_CHECK_NOT_NULL("CreateThreadpoolWork", hRet);
    return hRet;
}

VOID DWinAPI::SubmitThreadpoolWork(PTP_WORK pwk)
{
    ::SubmitThreadpoolWork(pwk);
}

VOID DWinAPI::WaitForThreadpoolWorkCallbacks(PTP_WORK pwk, BOOL fCancelPendingCallbacks)
{
    ::WaitForThreadpoolWorkCallbacks(pwk, fCancelPendingCallbacks);
}

VOID DWinAPI::CloseThreadpoolWork(PTP_WORK pwk)
{
    ::CloseThreadpoolWork(pwk);
}

PTP_TIMER DWinAPI::CreateThreadpoolTimer(PTP_TIMER_CALLBACK pfnti, PVOID pv, PTP_CALLBACK_ENVIRON pcbe)
{
    PTP_TIMER hRet = ::CreateThreadpoolTimer(pfnti, pv, pcbe);
    D_CHECK_NOT_NULL("CreateThreadpoolTimer", hRet);
    return hRet;
}

VOID DWinAPI::SetThreadpoolTimer(PTP_TIMER pti, PFILETIME pftDueTime, DWORD msPeriod, DWORD msWindowLength)
{
    ::SetThreadpoolTimer(pti, pftDueTime, msPeriod, msWindowLength);
}

BOOL DWinAPI::IsThreadpoolTimerSet(PTP_TIMER pti)
{
    return ::IsThreadpoolTimerSet(pti);
}

VOID DWinAPI::WaitForThreadpoolTimerCallbacks(PTP_TIMER pti, BOOL fCancelPendingCallbacks)
{
    ::WaitForThreadpoolTimerCallbacks(pti, fCancelPendingCallbacks);
}

VOID DWinAPI::CloseThreadpoolTimer(PTP_TIMER pti)
{
    ::CloseThreadpoolTimer(pti);
}

PTP_WAIT DWinAPI::CreateThreadpoolWait(PTP_WAIT_CALLBACK pfnwa, PVOID pv, PTP_CALLBACK_ENVIRON pcbe)
{
    PTP_WAIT hRet = ::CreateThreadpoolWait(pfnwa, pv, pcbe);
    D_CHECK_NOT_NULL("CreateThreadpoolWait", hRet);
    return hRet;
}

VOID DWinAPI::SetThreadpoolWait(PTP_WAIT pwa, HANDLE h, PFILETIME pftTimeout)
{
    ::SetThreadpoolWait(pwa, h, pftTimeout);
}

VOID DWinAPI::WaitForThreadpoolWaitCallbacks(PTP_WAIT pwa, BOOL fCancelPendingCallbacks)
{
    ::WaitForThreadpoolWaitCallbacks(pwa, fCancelPendingCallbacks);
}

VOID DWinAPI::CloseThreadpoolWait(PTP_WAIT pwa)
{
    ::CloseThreadpoolWait(pwa);
}

PTP_IO DWinAPI::CreateThreadpoolIo(HANDLE fl, PTP_WIN32_IO_CALLBACK pfnio, PVOID pv, PTP_CALLBACK_ENVIRON pcbe)
{
    PTP_IO hRet = ::CreateThreadpoolIo(fl, pfnio, pv, pcbe);
    D_CHECK_NOT_NULL("CreateThreadpoolIo", hRet);
    return hRet;
}

VOID DWinAPI::StartThreadpoolIo(PTP_IO pio)
{
    ::StartThreadpoolIo(pio);
}

VOID DWinAPI::CancelThreadpoolIo(PTP_IO pio)
{
    ::CancelThreadpoolIo(pio);
}

VOID DWinAPI::CloseThreadpoolIo(PTP_IO pio)
{
    ::CloseThreadpoolIo(pio);
}

VOID DWinAPI::WaitForThreadpoolIoCallbacks(PTP_IO pio, BOOL fCancelPendingCallbacks)
{
    ::WaitForThreadpoolIoCallbacks(pio, fCancelPendingCallbacks);
}

VOID DWinAPI::LeaveCriticalSectionWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, PCRITICAL_SECTION pcs)
{
    ::LeaveCriticalSectionWhenCallbackReturns(pci, pcs);
}

VOID DWinAPI::ReleaseMutexWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HANDLE mut)
{
    ::ReleaseMutexWhenCallbackReturns(pci, mut);
}

VOID DWinAPI::ReleaseSemaphoreWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HANDLE sem, DWORD crel)
{
    ::ReleaseSemaphoreWhenCallbackReturns(pci, sem, crel);
}

VOID DWinAPI::SetEventWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HANDLE evt)
{
    ::SetEventWhenCallbackReturns(pci, evt);
}

VOID DWinAPI::FreeLibraryWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HMODULE mod)
{
    ::FreeLibraryWhenCallbackReturns(pci, mod);
}

BOOL DWinAPI::CallbackMayRunLong(PTP_CALLBACK_INSTANCE pci)
{
    return ::CallbackMayRunLong(pci);
}

VOID DWinAPI::DisassociateCurrentThreadFromCallback(PTP_CALLBACK_INSTANCE pci)
{
    ::DisassociateCurrentThreadFromCallback(pci);
}

PTP_POOL DWinAPI::CreateThreadpool(PVOID reserved)
{
    PTP_POOL hRet = ::CreateThreadpool(reserved);
    D_CHECK_NOT_NULL("CreateThreadpool", hRet);
    return hRet;
}

BOOL DWinAPI::SetThreadpoolThreadMinimum(PTP_POOL ptpp, DWORD cthrdMic)
{
    BOOL bOK = ::SetThreadpoolThreadMinimum(ptpp, cthrdMic);
    D_CHECK_BOOL("SetThreadpoolThreadMinimum", bOK);
    return bOK;
}

VOID DWinAPI::SetThreadpoolThreadMaximum(PTP_POOL ptpp, DWORD cthrdMost)
{
    ::SetThreadpoolThreadMaximum(ptpp, cthrdMost);
}

VOID DWinAPI::CloseThreadpool(PTP_POOL ptpp)
{
    ::CloseThreadpool(ptpp);
}

VOID DWinAPI::InitializeThreadpoolEnvironment(PTP_CALLBACK_ENVIRON pcbe)
{
    ::InitializeThreadpoolEnvironment(pcbe);
}

VOID DWinAPI::DestroyThreadpoolEnvironment(PTP_CALLBACK_ENVIRON pcbe)
{
    ::DestroyThreadpoolEnvironment(pcbe);
}

VOID DWinAPI::SetThreadpoolCallbackPool(PTP_CALLBACK_ENVIRON pcbe, PTP_POOL ptpp)
{
    ::SetThreadpoolCallbackPool(pcbe, ptpp);
}

VOID DWinAPI::SetThreadpoolCallbackRunsLong(PTP_CALLBACK_ENVIRON pcbe)
{
    ::SetThreadpoolCallbackRunsLong(pcbe);
}

VOID DWinAPI::SetThreadpoolCallbackLibrary(PTP_CALLBACK_ENVIRON pcbe, PVOID mod)
{
    ::SetThreadpoolCallbackLibrary(pcbe, mod);
}

PTP_CLEANUP_GROUP DWinAPI::CreateThreadpoolCleanupGroup()
{
    PTP_CLEANUP_GROUP hRet = ::CreateThreadpoolCleanupGroup();
    D_CHECK_NOT_NULL("CreateThreadpoolCleanupGroup", hRet);
    return hRet;
}

VOID DWinAPI::SetThreadpoolCallbackCleanupGroup(PTP_CALLBACK_ENVIRON pcbe, PTP_CLEANUP_GROUP ptpcg,
                                                PTP_CLEANUP_GROUP_CANCEL_CALLBACK pfng)
{
    ::SetThreadpoolCallbackCleanupGroup(pcbe, ptpcg, pfng);
}

VOID DWinAPI::CleanupGroupCancelCallback(PVOID ObjectContext, PVOID CleanupContext)
{
    D_UNUSED(ObjectContext);
    D_UNUSED(CleanupContext);
}

VOID DWinAPI::CloseThreadpoolCleanupGroupMembers(PTP_CLEANUP_GROUP ptpcg, BOOL fCancelPendingCallbacks,
                                                 PVOID pvCleanupContext)
{
    ::CloseThreadpoolCleanupGroupMembers(ptpcg, fCancelPendingCallbacks, pvCleanupContext);
}

VOID DWinAPI::CloseThreadpoolCleanupGroup(PTP_CLEANUP_GROUP ptpcg)
{
    ::CloseThreadpoolCleanupGroup(ptpcg);
}


//Fiber API
LPVOID DWinAPI::ConvertThreadToFiber(LPVOID lpParameter)
{
    LPVOID hRet = ::ConvertThreadToFiber(lpParameter);
    D_CHECK_NOT_NULL("ConvertThreadToFiber", hRet);
    return hRet;
}

LPVOID DWinAPI::ConvertThreadToFiberEx(LPVOID lpParameter, DWORD dwFlags)
{
    LPVOID hRet = ::ConvertThreadToFiberEx(lpParameter, dwFlags);
    D_CHECK_NOT_NULL("ConvertThreadToFiberEx", hRet);
    return hRet;
}

LPVOID DWinAPI::CreateFiber(SIZE_T dwStackSize, LPFIBER_START_ROUTINE lpStartAddress, LPVOID lpParameter)
{
    LPVOID hRet = ::CreateFiber(dwStackSize, lpStartAddress, lpParameter);
    D_CHECK_NOT_NULL("CreateFiber", hRet);
    return hRet;
}

LPVOID DWinAPI::CreateFiberEx(SIZE_T dwStackCommitSize, SIZE_T dwStackReserveSize, DWORD dwFlags,
                              LPFIBER_START_ROUTINE lpStartAddress, LPVOID lpParameter)
{
    LPVOID hRet = ::CreateFiberEx(dwStackCommitSize, dwStackReserveSize, dwFlags, lpStartAddress, lpParameter);
    D_CHECK_NOT_NULL("CreateFiberEx", hRet);
    return hRet;
}

VOID DWinAPI::SwitchToFiber(LPVOID lpFiber)
{
    ::SwitchToFiber(lpFiber);
}

VOID DWinAPI::DeleteFiber(LPVOID lpFiber)
{
    ::DeleteFiber(lpFiber);
}

DWORD DWinAPI::FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback)
{
    DWORD dwRet = ::FlsAlloc(lpCallback);
    D_CHECK_NOT_EQUAL("FlsAlloc", dwRet, FLS_OUT_OF_INDEXES);
    return dwRet;
}

BOOL DWinAPI::FlsFree(DWORD dwFlsIndex)
{
    BOOL bOK = ::FlsFree(dwFlsIndex);
    D_CHECK_BOOL("FlsFree", bOK);
    return bOK;
}

PVOID DWinAPI::FlsGetValue(DWORD dwFlsIndex)
{
    PVOID hRet = ::FlsGetValue(dwFlsIndex);
    if (hRet == NULL && ::GetLastError() != NO_ERROR)
    {
        D_CHECK_LOG_FAIL("FlsGetValue");
    }
    return hRet;
}

BOOL DWinAPI::FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData)
{
    BOOL bOK = ::FlsSetValue(dwFlsIndex, lpFlsData);
    D_CHECK_BOOL("FlsSetValue", bOK);
    return bOK;
}

BOOL DWinAPI::IsThreadAFiber()
{
    return ::IsThreadAFiber();
}

LPVOID DWinAPI::GetCurrentFiber()
{
    return ::GetCurrentFiber();
}

LPVOID DWinAPI::GetFiberData()
{
    return ::GetFiberData();
}

//SysInfo API
DWORD DWinAPI::GetCurrentProcessorNumber()
{
    return ::GetCurrentProcessorNumber();
}

void DWinAPI::GetSystemInfo(LPSYSTEM_INFO lpSystemInfo)
{
    ::GetSystemInfo(lpSystemInfo);
}

BOOL DWinAPI::GetLogicalProcessorInformation(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION Buffer, PDWORD ReturnLength)
{
    BOOL bOK = ::GetLogicalProcessorInformation(Buffer, ReturnLength);
    if (!bOK && ::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        D_CHECK_LOG_FAIL("GetLogicalProcessorInformation");
    }
    return bOK;
}

BOOL DWinAPI::IsWow64Process(HANDLE hProcess, PBOOL Wow64Process)
{
    BOOL bOK = ::IsWow64Process(hProcess, Wow64Process);
    D_CHECK_BOOL("IsWow64Process", bOK);
    return bOK;
}

void DWinAPI::GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo)
{
    ::GetNativeSystemInfo(lpSystemInfo);
}

BOOL DWinAPI::GlobalMemoryStatusEx(LPMEMORYSTATUSEX lpBuffer)
{
    BOOL bOK = ::GlobalMemoryStatusEx(lpBuffer);
    D_CHECK_BOOL("GlobalMemoryStatusEx", bOK);
    return bOK;
}

BOOL DWinAPI::GetNumaProcessorNode(UCHAR Processor, PUCHAR NodeNumber)
{
    BOOL bOK = ::GetNumaProcessorNode(Processor, NodeNumber);
    D_CHECK_BOOL("GetNumaProcessorNode", bOK);
    return bOK;
}

BOOL DWinAPI::GetNumaHighestNodeNumber(PULONG HighestNodeNumber)
{
    BOOL bOK = ::GetNumaHighestNodeNumber(HighestNodeNumber);
    D_CHECK_BOOL("GetNumaHighestNodeNumber", bOK);
    return bOK;
}

BOOL DWinAPI::GetNumaNodeProcessorMask(UCHAR Node, PULONGLONG ProcessorMask)
{
    BOOL bOK = ::GetNumaNodeProcessorMask(Node, ProcessorMask);
    D_CHECK_BOOL("GetNumaNodeProcessorMask", bOK);
    return bOK;
}


//Virtual Memory API
SIZE_T DWinAPI::VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength)
{
    SIZE_T nRet = ::VirtualQuery(lpAddress, lpBuffer, dwLength);
    D_CHECK_NOT_ZERO("VirtualQuery", nRet);
    return nRet;
}

SIZE_T DWinAPI::VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength)
{
    SIZE_T nRet = ::VirtualQueryEx(hProcess, lpAddress, lpBuffer, dwLength);
    D_CHECK_NOT_ZERO("VirtualQueryEx", nRet);
    return nRet;
}

LPVOID DWinAPI::VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect)
{
    LPVOID hRet = ::VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
    D_CHECK_NOT_NULL("VirtualAlloc", hRet);
    return hRet;
}

LPVOID DWinAPI::VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType,
                               DWORD flProtect)
{
    LPVOID hRet = ::VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, flProtect);
    D_CHECK_NOT_NULL("VirtualAllocEx", hRet);
    return hRet;
}

LPVOID DWinAPI::VirtualAllocExNuma(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType,
                                   DWORD flProtect, DWORD nndPreferred)
{
    LPVOID hRet = ::VirtualAllocExNuma(hProcess, lpAddress, dwSize, flAllocationType, flProtect, nndPreferred);
    D_CHECK_NOT_NULL("VirtualAllocExNuma", hRet);
    return hRet;
}

SIZE_T DWinAPI::GetLargePageMinimum()
{
    return ::GetLargePageMinimum();
}

BOOL DWinAPI::VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType)
{
    BOOL bOK = ::VirtualFree(lpAddress, dwSize, dwFreeType);
    D_CHECK_BOOL("VirtualFree", bOK);
    return bOK;
}

BOOL DWinAPI::VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType)
{
    BOOL bOK = ::VirtualFreeEx(hProcess, lpAddress, dwSize, dwFreeType);
    D_CHECK_BOOL("VirtualFreeEx", bOK);
    return bOK;
}

BOOL DWinAPI::VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect)
{
    BOOL bOK = ::VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect);
    D_CHECK_BOOL("VirtualProtect", bOK);
    return bOK;
}

BOOL DWinAPI::VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect,
                               PDWORD lpflOldProtect)
{
    BOOL bOK = ::VirtualProtectEx(hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect);
    D_CHECK_BOOL("VirtualProtectEx", bOK);
    return bOK;
}

BOOL DWinAPI::VirtualLock(LPVOID lpAddress, SIZE_T dwSize)
{
    BOOL bOK = ::VirtualLock(lpAddress, dwSize);
    D_CHECK_BOOL("VirtualLock", bOK);
    return bOK;
}

BOOL DWinAPI::VirtualUnlock(LPVOID lpAddress, SIZE_T dwSize)
{
    BOOL bOK = ::VirtualUnlock(lpAddress, dwSize);
    D_CHECK_BOOL("VirtualUnlock", bOK);
    return bOK;
}

BOOL DWinAPI::AllocateUserPhysicalPages(HANDLE hProcess, PULONG_PTR NumberOfPages, PULONG_PTR UserPfnArray)
{
    BOOL bOK = ::AllocateUserPhysicalPages(hProcess, NumberOfPages, UserPfnArray);
    D_CHECK_BOOL("AllocateUserPhysicalPages", bOK);
    return bOK;
}

BOOL DWinAPI::MapUserPhysicalPages(PVOID lpAddress, ULONG_PTR NumberOfPages, PULONG_PTR UserPfnArray)
{
    BOOL bOK = ::MapUserPhysicalPages(lpAddress, NumberOfPages, UserPfnArray);
    D_CHECK_BOOL("MapUserPhysicalPages", bOK);
    return bOK;
}

BOOL DWinAPI::FreeUserPhysicalPages(HANDLE hProcess, PULONG_PTR NumberOfPages, PULONG_PTR UserPfnArray)
{
    BOOL bOK = ::FreeUserPhysicalPages(hProcess, NumberOfPages, UserPfnArray);
    D_CHECK_BOOL("FreeUserPhysicalPages", bOK);
    return bOK;
}


//File Mapping API
HANDLE DWinAPI::CreateFileMappingW(HANDLE hFile, LPSECURITY_ATTRIBUTES lpAttributes, DWORD flProtect,
                                   DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName)
{
    HANDLE hHandle = ::CreateFileMappingW(hFile, lpAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName);
    D_CHECK_HANDLE("CreateFileMappingW", hHandle);
    return hHandle;
}

LPVOID DWinAPI::MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh,
                              DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap)
{
    LPVOID pRet =
        ::MapViewOfFile(hFileMappingObject, dwDesiredAccess, dwFileOffsetHigh, dwFileOffsetLow, dwNumberOfBytesToMap);
    D_CHECK_NOT_NULL("MapViewOfFile", pRet);
    return pRet;
}

LPVOID DWinAPI::MapViewOfFileEx(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh,
                                DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap, LPVOID lpBaseAddress)
{
    LPVOID pRet = ::MapViewOfFileEx(hFileMappingObject, dwDesiredAccess, dwFileOffsetHigh, dwFileOffsetLow,
                                    dwNumberOfBytesToMap, lpBaseAddress);
    D_CHECK_NOT_NULL("MapViewOfFileEx", pRet);
    return pRet;
}

BOOL DWinAPI::UnmapViewOfFile(LPCVOID lpBaseAddress)
{
    BOOL bRet = ::UnmapViewOfFile(lpBaseAddress);
    D_CHECK_BOOL("UnmapViewOfFile", bRet);
    return bRet;
}


//Heap API
HANDLE DWinAPI::GetProcessHeap()  // /HEAP:reserve[, commit]
{
    HANDLE hHandle = ::GetProcessHeap();
    D_CHECK_NOT_NULL("GetProcessHeap", hHandle);
    return hHandle;
}

HANDLE DWinAPI::HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize)
{
    HANDLE hHandle = ::HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
    D_CHECK_NOT_NULL("HeapCreate", hHandle);
    return hHandle;
}

LPVOID DWinAPI::HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes)
{
    LPVOID pRet = ::HeapAlloc(hHeap, dwFlags, dwBytes);
    D_CHECK_NOT_NULL("HeapAlloc", pRet);
    return pRet;
}

LPVOID DWinAPI::HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes)
{
    LPVOID pRet = ::HeapReAlloc(hHeap, dwFlags, lpMem, dwBytes);
    if (D_HasBitSet(dwFlags, HEAP_REALLOC_IN_PLACE_ONLY))
    {
        D_CHECK_EQUAL("HeapReAlloc", pRet, lpMem);
    }
    else
    {
        D_CHECK_NOT_NULL("HeapReAlloc", pRet);
    }
    return pRet;
}

SIZE_T DWinAPI::HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem)
{
    SIZE_T dwRet = ::HeapSize(hHeap, dwFlags, lpMem);
    D_CHECK_NOT_EQUAL("HeapSize", dwRet, (SIZE_T)-1);
    return dwRet;
}

BOOL DWinAPI::HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem)
{
    BOOL bRet = ::HeapFree(hHeap, dwFlags, lpMem);
    D_CHECK_BOOL("HeapFree", bRet);
    return bRet;
}

BOOL DWinAPI::HeapDestroy(HANDLE hHeap)
{
    BOOL bOK = ::HeapDestroy(hHeap);
    D_CHECK_BOOL("HeapDestroy", bOK);
    return bOK;
}

BOOL DWinAPI::HeapSetInformation(HANDLE HeapHandle, HEAP_INFORMATION_CLASS HeapInformationClass, PVOID HeapInformation,
                                 SIZE_T HeapInformationLength)
{
    BOOL bOK = ::HeapSetInformation(HeapHandle, HeapInformationClass, HeapInformation, HeapInformationLength);
    D_CHECK_BOOL("HeapSetInformation", bOK);
    return bOK;
}

BOOL DWinAPI::HeapQueryInformation(HANDLE HeapHandle, HEAP_INFORMATION_CLASS HeapInformationClass,
                                   PVOID HeapInformation, SIZE_T HeapInformationLength, PSIZE_T ReturnLength)
{
    BOOL bOK =
        ::HeapQueryInformation(HeapHandle, HeapInformationClass, HeapInformation, HeapInformationLength, ReturnLength);
    D_CHECK_BOOL("HeapQueryInformation", bOK);
    return bOK;
}

BOOL DWinAPI::Heap32First(LPHEAPENTRY32 lphe, DWORD th32ProcessID, ULONG_PTR th32HeapID)
{
    BOOL bOK = ::Heap32First(lphe, th32ProcessID, th32HeapID);
    D_CHECK_BOOL("Heap32First", bOK);
    return bOK;
}

BOOL DWinAPI::Heap32Next(LPHEAPENTRY32 lphe)
{
    BOOL bOK = ::Heap32Next(lphe);
    if (!bOK && ::GetLastError() != ERROR_NO_MORE_ITEMS)
    {
        D_CHECK_LOG_FAIL("Heap32Next");
    }
    return bOK;
}

BOOL DWinAPI::Heap32ListFirst(HANDLE hSnapshot, LPHEAPLIST32 lphl)
{
    BOOL bOK = ::Heap32ListFirst(hSnapshot, lphl);
    D_CHECK_BOOL("Heap32ListFirst", bOK);
    return bOK;
}

BOOL DWinAPI::Heap32ListNext(HANDLE hSnapshot, LPHEAPLIST32 lphl)
{
    BOOL bOK = ::Heap32ListNext(hSnapshot, lphl);
    if (!bOK && ::GetLastError() != ERROR_NO_MORE_ITEMS)
    {
        D_CHECK_LOG_FAIL("Heap32ListNext");
    }
    return bOK;
}

DWORD DWinAPI::GetProcessHeaps(DWORD NumberOfHeaps, PHANDLE ProcessHeaps)
{
    DWORD bRet = ::GetProcessHeaps(NumberOfHeaps, ProcessHeaps);
    D_CHECK_NOT_ZERO("GetProcessHeaps", bRet);  //OR >NumberOfHeaps
    return bRet;
}

BOOL DWinAPI::HeapValidate(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem)
{
    BOOL bOK = ::HeapValidate(hHeap, dwFlags, lpMem);
    D_CHECK_BOOL("HeapValidate", bOK);
    return bOK;
}

SIZE_T DWinAPI::HeapCompact(HANDLE hHeap, DWORD dwFlags)
{
    SIZE_T nRet = ::HeapCompact(hHeap, dwFlags);
    D_CHECK_NOT_ZERO("HeapCompact", nRet);
    return nRet;
}

BOOL DWinAPI::HeapLock(HANDLE hHeap)
{
    BOOL bOK = ::HeapLock(hHeap);
    D_CHECK_BOOL("HeapLock", bOK);
    return bOK;
}

BOOL DWinAPI::HeapUnlock(HANDLE hHeap)
{
    BOOL bOK = ::HeapUnlock(hHeap);
    D_CHECK_BOOL("HeapUnlock", bOK);
    return bOK;
}

BOOL DWinAPI::HeapWalk(HANDLE hHeap, LPPROCESS_HEAP_ENTRY lpEntry)
{
    BOOL bOK = ::HeapWalk(hHeap, lpEntry);
    if (!bOK && ::GetLastError() != ERROR_NO_MORE_ITEMS)
    {
        D_CHECK_LOG_FAIL("HeapWalk");
    }
    return bOK;
}

//Local API, Alloc from Default Heap
HLOCAL DWinAPI::LocalAlloc(UINT uFlags, SIZE_T uBytes)
{
    LPVOID pRet = ::LocalAlloc(uFlags, uBytes);
    D_CHECK_NOT_NULL("LocalAlloc", pRet);
    return pRet;
}

UINT DWinAPI::LocalFlags(HLOCAL hMem)
{
    UINT dwRet = ::LocalFlags(hMem);
    D_CHECK_NOT_EQUAL("LocalFlags", dwRet, LMEM_INVALID_HANDLE);
    return dwRet;
}

UINT DWinAPI::LocalSize(HLOCAL hMem)
{
    UINT dwRet = (UINT)::LocalSize(hMem);  // 旧码误调 ::LocalFlags, 返回的是标志位不是大小 (审计)
    D_CHECK_NOT_ZERO("LocalSize", dwRet);
    return dwRet;
}

HLOCAL DWinAPI::LocalReAlloc(HLOCAL hMem, SIZE_T uBytes, UINT uFlags)
{
    LPVOID pRet = ::LocalReAlloc(hMem, uBytes, uFlags);
    D_CHECK_NOT_NULL("LocalReAlloc", pRet);
    return pRet;
}

LPVOID DWinAPI::LocalLock(HLOCAL hMem)
{
    LPVOID nRet = ::LocalLock(hMem);
    D_CHECK_NOT_ZERO("LocalLock", nRet);
    return nRet;
}

BOOL DWinAPI::LocalUnlock(HLOCAL hMem)
{
    BOOL bOK = ::LocalUnlock(hMem);
    if (!bOK && ::GetLastError() != NO_ERROR)
    {
        D_CHECK_LOG_FAIL("LocalUnlock");
    }
    return bOK;
}

HLOCAL DWinAPI::LocalFree(HLOCAL hMem)
{
    HLOCAL hLocal = ::LocalFree(hMem);
    D_CHECK_IS_NULL("LocalFree", hLocal);
    return hLocal;
}

//Global API, Alloc from Default Heap
HGLOBAL DWinAPI::GlobalAlloc(UINT uFlags, SIZE_T dwBytes)
{
    LPVOID pRet = ::GlobalAlloc(uFlags, dwBytes);
    D_CHECK_NOT_NULL("GlobalAlloc", pRet);
    return pRet;
}

UINT DWinAPI::GlobalFlags(HGLOBAL hMem)
{
    UINT dwRet = ::GlobalFlags(hMem);  // 旧码误调 ::LocalFlags (审计)
    D_CHECK_NOT_EQUAL("GlobalFlags", dwRet, GMEM_INVALID_HANDLE);
    return dwRet;
}

SIZE_T DWinAPI::GlobalSize(HGLOBAL hMem)
{
    SIZE_T dwRet = ::GlobalSize(hMem);
    D_CHECK_NOT_ZERO("GlobalSize", dwRet);
    return dwRet;
}

HGLOBAL DWinAPI::GlobalReAlloc(HGLOBAL hMem, SIZE_T dwBytes, UINT uFlags)
{
    LPVOID pRet = ::GlobalReAlloc(hMem, dwBytes, uFlags);
    D_CHECK_NOT_NULL("GlobalReAlloc", pRet);
    return pRet;
}

LPVOID DWinAPI::GlobalLock(HGLOBAL hMem)
{
    LPVOID pRet = ::GlobalLock(hMem);
    D_CHECK_NOT_NULL("GlobalLock", pRet);
    return pRet;
}

BOOL DWinAPI::GlobalUnlock(HGLOBAL hMem)
{
    BOOL bOK = ::GlobalUnlock(hMem);
    if (!bOK && ::GetLastError() != NO_ERROR)
    {
        D_CHECK_LOG_FAIL("GlobalUnlock");
    }
    return bOK;
}

HGLOBAL DWinAPI::GlobalFree(HGLOBAL hMem)
{
    HGLOBAL hGlobal = ::GlobalFree(hMem);
    D_CHECK_IS_NULL("GlobalFree", hGlobal);
    return hGlobal;
}


//Dll
HMODULE DWinAPI::LoadLibraryW(LPCWSTR lpFileName)
{
    HMODULE hModule = ::LoadLibraryW(lpFileName);
    D_CHECK_NOT_NULL("LoadLibraryW", hModule);
    return hModule;
}

HMODULE DWinAPI::LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    HMODULE hModule = ::LoadLibraryExW(lpLibFileName, hFile, dwFlags);
    D_CHECK_NOT_NULL("LoadLibraryExW", hModule);
    return hModule;
}

BOOL DWinAPI::FreeLibrary(HMODULE hModule)
{
    BOOL bOK = ::FreeLibrary(hModule);
    D_CHECK_BOOL("FreeLibrary", bOK);
    return bOK;
}

VOID DWinAPI::FreeLibraryAndExitThread(HMODULE hModule, DWORD dwExitCode)
{
    ::FreeLibraryAndExitThread(hModule, dwExitCode);
}

HMODULE DWinAPI::GetModuleHandleW(LPCWSTR lpModuleName)
{
    HMODULE pRet = ::GetModuleHandleW(lpModuleName);
    D_CHECK_NOT_NULL("GetModuleHandleW", pRet);
    return pRet;
}

BOOL DWinAPI::GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule)
{
    BOOL bRet = ::GetModuleHandleExW(dwFlags, lpModuleName, phModule);
    D_CHECK_BOOL("GetModuleHandleExW", bRet);
    return bRet;
}

DWORD DWinAPI::GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
{
    DWORD dwRet = ::GetModuleFileNameW(hModule, lpFilename, nSize);
    D_CHECK_NOT_ZERO("GetModuleFileNameW", dwRet);
    return dwRet;
}

UINT DWinAPI::GetSystemDirectoryW(LPWSTR lpBuffer, UINT uSize)
{
    UINT n = ::GetSystemDirectoryW(lpBuffer, uSize);
    D_CHECK_NOT_ZERO("GetSystemDirectoryW", n);
    return n;
}

UINT DWinAPI::GetWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize)
{
    UINT n = ::GetWindowsDirectoryW(lpBuffer, uSize);
    D_CHECK_NOT_ZERO("GetWindowsDirectoryW", n);
    return n;
}

DWORD DWinAPI::GetTempPathA(DWORD nBufferLength, LPSTR lpBuffer)
{
    DWORD n = ::GetTempPathA(nBufferLength, lpBuffer);
    D_CHECK_NOT_ZERO("GetTempPathA", n);
    return n;
}

DWORD DWinAPI::GetTempPathW(DWORD nBufferLength, LPWSTR lpBuffer)
{
    DWORD n = ::GetTempPathW(nBufferLength, lpBuffer);
    D_CHECK_NOT_ZERO("GetTempPathW", n);
    return n;
}

DWORD DWinAPI::GetShortPathNameW(LPCWSTR lpszLongPath, LPWSTR lpszShortPath, DWORD cchBuffer)
{
    DWORD n = ::GetShortPathNameW(lpszLongPath, lpszShortPath, cchBuffer);
    D_CHECK_NOT_ZERO("GetShortPathNameW", n);
    return n;
}

HRESULT DWinAPI::SHGetSpecialFolderLocation(HWND hwndOwner, int nFolder, LPITEMIDLIST* ppidl)
{
    HRESULT hr = ::SHGetSpecialFolderLocation(hwndOwner, nFolder, ppidl);
    // HRESULT 没专用 D_CHECK 宏 (惯例 FAILED(hr) 判定); 失败信息由调用方按需上报.
    return hr;
}

BOOL DWinAPI::SHGetPathFromIDListW(LPCITEMIDLIST pidl, LPWSTR pszPath)
{
    BOOL bOK = ::SHGetPathFromIDListW(pidl, pszPath);
    D_CHECK_BOOL("SHGetPathFromIDListW", bOK);
    return bOK;
}

FARPROC DWinAPI::GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
{
    FARPROC pRet = ::GetProcAddress(hModule, lpProcName);
    D_CHECK_NOT_NULL("GetProcAddress", pRet);
    return pRet;
}

BOOL DWinAPI::DisableThreadLibraryCalls(HMODULE hModule)
{
    BOOL bRet = ::DisableThreadLibraryCalls(hModule);
    D_CHECK_BOOL("DisableThreadLibraryCalls", bRet);
    return bRet;
}

//TLS API
DWORD DWinAPI::TlsAlloc()
{
    UINT dwRet = ::TlsAlloc();
    D_CHECK_NOT_EQUAL("TlsAlloc", dwRet, TLS_OUT_OF_INDEXES);
    return dwRet;
}

BOOL DWinAPI::TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue)
{
    BOOL bRet = ::TlsSetValue(dwTlsIndex, lpTlsValue);
    D_CHECK_BOOL("TlsSetValue", bRet);
    return bRet;
}

LPVOID DWinAPI::TlsGetValue(DWORD dwTlsIndex)
{
    return ::TlsGetValue(dwTlsIndex);
}

BOOL DWinAPI::TlsFree(DWORD dwTlsIndex)
{
    BOOL bRet = ::TlsFree(dwTlsIndex);
    D_CHECK_BOOL("TlsFree", bRet);
    return bRet;
}

//Dll inject
HHOOK DWinAPI::SetWindowsHookExW(int idHook, HOOKPROC lpfn, HINSTANCE hMod, DWORD dwThreadId)
{
    HHOOK pRet = ::SetWindowsHookExW(idHook, lpfn, hMod, dwThreadId);
    D_CHECK_NOT_NULL("SetWindowsHookExW", pRet);
    return pRet;
}

BOOL DWinAPI::UnhookWindowsHookEx(HHOOK hhk)
{
    BOOL bRet = ::UnhookWindowsHookEx(hhk);
    D_CHECK_BOOL("UnhookWindowsHookEx", bRet);
    return bRet;
}

HANDLE DWinAPI::CreateRemoteThread(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize,
                                   LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags,
                                   LPDWORD lpThreadId)
{
    HANDLE pRet = ::CreateRemoteThread(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter,
                                       dwCreationFlags, lpThreadId);
    D_CHECK_NOT_NULL("CreateRemoteThread", pRet);
    return pRet;
}

BOOL DWinAPI::ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize,
                                SIZE_T* lpNumberOfBytesRead)
{
    BOOL bRet = ::ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead);
    D_CHECK_BOOL("ReadProcessMemory", bRet);
    return bRet;
}

BOOL DWinAPI::WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize,
                                 SIZE_T* lpNumberOfBytesWritten)
{
    BOOL bRet = ::WriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten);
    D_CHECK_BOOL("WriteProcessMemory", bRet);
    return bRet;
}

//Console API
BOOL DWinAPI::WriteConsoleW(HANDLE hConsoleOutput, const VOID* lpBuffer, DWORD nNumberOfCharsToWrite,
                            LPDWORD lpNumberOfCharsWritten, LPVOID lpReserved)
{
    BOOL bRet = ::WriteConsoleW(hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved);
    D_CHECK_BOOL("WriteConsoleW", bRet);
    return bRet;
}

BOOL DWinAPI::WriteConsoleInputW(HANDLE hConsoleInput, const INPUT_RECORD* lpBuffer, DWORD nLength,
                                 LPDWORD lpNumberOfEventsWritten)
{
    BOOL bRet = ::WriteConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsWritten);
    D_CHECK_BOOL("WriteConsoleInputW", bRet);
    return bRet;
}

BOOL DWinAPI::WriteConsoleOutputW(HANDLE hConsoleOutput, const CHAR_INFO* lpBuffer, COORD dwBufferSize,
                                  COORD dwBufferCoord, PSMALL_RECT lpWriteRegion)
{
    BOOL bRet = ::WriteConsoleOutputW(hConsoleOutput, lpBuffer, dwBufferSize, dwBufferCoord, lpWriteRegion);
    D_CHECK_BOOL("WriteConsoleOutputW", bRet);
    return bRet;
}

BOOL DWinAPI::WriteConsoleOutputAttribute(HANDLE hConsoleOutput, const WORD* lpAttribute, DWORD nLength,
                                          COORD dwWriteCoord, LPDWORD lpNumberOfAttrsWritten)
{
    BOOL bRet =
        ::WriteConsoleOutputAttribute(hConsoleOutput, lpAttribute, nLength, dwWriteCoord, lpNumberOfAttrsWritten);
    D_CHECK_BOOL("WriteConsoleOutputAttribute", bRet);
    return bRet;
}

BOOL DWinAPI::WriteConsoleOutputCharacterW(HANDLE hConsoleOutput, LPCWSTR lpCharacter, DWORD nLength,
                                           COORD dwWriteCoord, LPDWORD lpNumberOfCharsWritten)
{
    BOOL bRet =
        ::WriteConsoleOutputCharacterW(hConsoleOutput, lpCharacter, nLength, dwWriteCoord, lpNumberOfCharsWritten);
    D_CHECK_BOOL("WriteConsoleOutputCharacterW", bRet);
    return bRet;
}

BOOL DWinAPI::ReadConsoleW(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead,
                           LPDWORD lpNumberOfCharsRead, PCONSOLE_READCONSOLE_CONTROL pInputControl)
{
    BOOL bRet = ::ReadConsoleW(hConsoleInput, lpBuffer, nNumberOfCharsToRead, lpNumberOfCharsRead, pInputControl);
    D_CHECK_BOOL("ReadConsoleW", bRet);
    return bRet;
}

BOOL DWinAPI::ReadConsoleInputW(HANDLE hConsoleInput, PINPUT_RECORD lpBuffer, DWORD nLength,
                                LPDWORD lpNumberOfEventsRead)
{
    BOOL bRet = ::ReadConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
    D_CHECK_BOOL("ReadConsoleInputW", bRet);
    return bRet;
}

BOOL DWinAPI::ReadConsoleOutputW(HANDLE hConsoleOutput, PCHAR_INFO lpBuffer, COORD dwBufferSize, COORD dwBufferCoord,
                                 PSMALL_RECT lpReadRegion)
{
    BOOL bRet = ::ReadConsoleOutputW(hConsoleOutput, lpBuffer, dwBufferSize, dwBufferCoord, lpReadRegion);
    D_CHECK_BOOL("ReadConsoleOutputW", bRet);
    return bRet;
}

BOOL DWinAPI::ReadConsoleOutputAttribute(HANDLE hConsoleOutput, LPWORD lpAttribute, DWORD nLength, COORD dwReadCoord,
                                         LPDWORD lpNumberOfAttrsRead)
{
    BOOL bRet = ::ReadConsoleOutputAttribute(hConsoleOutput, lpAttribute, nLength, dwReadCoord, lpNumberOfAttrsRead);
    D_CHECK_BOOL("ReadConsoleOutputAttribute", bRet);
    return bRet;
}

BOOL DWinAPI::ReadConsoleOutputCharacterW(HANDLE hConsoleOutput, LPWSTR lpCharacter, DWORD nLength, COORD dwReadCoord,
                                          LPDWORD lpNumberOfCharsRead)
{
    BOOL bRet = ::ReadConsoleOutputCharacterW(hConsoleOutput, lpCharacter, nLength, dwReadCoord, lpNumberOfCharsRead);
    D_CHECK_BOOL("ReadConsoleOutputCharacterW", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleActiveScreenBuffer(HANDLE hConsoleOutput)
{
    BOOL bRet = ::SetConsoleActiveScreenBuffer(hConsoleOutput);
    D_CHECK_BOOL("SetConsoleActiveScreenBuffer", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleCP(UINT wCodePageID)
{
    BOOL bRet = ::SetConsoleCP(wCodePageID);
    D_CHECK_BOOL("SetConsoleCP", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleCtrlHandler(PHANDLER_ROUTINE HandlerRoutine, BOOL Add)
{
    BOOL bRet = ::SetConsoleCtrlHandler(HandlerRoutine, Add);
    D_CHECK_BOOL("SetConsoleCtrlHandler", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleCursorInfo(HANDLE hConsoleOutput, const CONSOLE_CURSOR_INFO* lpConsoleCursorInfo)
{
    BOOL bRet = ::SetConsoleCursorInfo(hConsoleOutput, lpConsoleCursorInfo);
    D_CHECK_BOOL("SetConsoleCursorInfo", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleCursorPosition(HANDLE hConsoleOutput, COORD dwCursorPosition)
{
    BOOL bRet = ::SetConsoleCursorPosition(hConsoleOutput, dwCursorPosition);
    D_CHECK_BOOL("SetConsoleCursorPosition", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleDisplayMode(HANDLE hConsoleOutput, DWORD dwFlags, PCOORD lpNewScreenBufferDimensions)
{
    BOOL bRet = ::SetConsoleDisplayMode(hConsoleOutput, dwFlags, lpNewScreenBufferDimensions);
    D_CHECK_BOOL("SetConsoleDisplayMode", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleHistoryInfo(PCONSOLE_HISTORY_INFO lpConsoleHistoryInfo)
{
    BOOL bRet = ::SetConsoleHistoryInfo(lpConsoleHistoryInfo);
    D_CHECK_BOOL("SetConsoleHistoryInfo", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode)
{
    BOOL bRet = ::SetConsoleMode(hConsoleHandle, dwMode);
    D_CHECK_BOOL("SetConsoleMode", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleOutputCP(UINT wCodePageID)
{
    BOOL bRet = ::SetConsoleOutputCP(wCodePageID);
    D_CHECK_BOOL("SetConsoleOutputCP", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleScreenBufferInfoEx(HANDLE hConsoleOutput,
                                           PCONSOLE_SCREEN_BUFFER_INFOEX lpConsoleScreenBufferInfoEx)
{
    BOOL bRet = ::SetConsoleScreenBufferInfoEx(hConsoleOutput, lpConsoleScreenBufferInfoEx);
    D_CHECK_BOOL("SetConsoleScreenBufferInfoEx", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleScreenBufferSize(HANDLE hConsoleOutput, COORD dwSize)
{
    BOOL bRet = ::SetConsoleScreenBufferSize(hConsoleOutput, dwSize);
    D_CHECK_BOOL("SetConsoleScreenBufferSize", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleTextAttribute(HANDLE hConsoleOutput, WORD wAttributes)
{
    // 不走 D_CHECK_BOOL: 本函数在 DLogger 的控制台写路径里被调用, 失败 (stdout 重定向到文件时必失败) 再经
    // DLogError 报错就是回到 DLogger → 无穷递归栈溢出 (2026-09 Win32 Debug 实测). 失败静默, 由调用方判返回值.
    return ::SetConsoleTextAttribute(hConsoleOutput, wAttributes);
}

BOOL DWinAPI::SetConsoleTitleW(LPCWSTR lpConsoleTitle)
{
    BOOL bRet = ::SetConsoleTitleW(lpConsoleTitle);
    D_CHECK_BOOL("SetConsoleTitleW", bRet);
    return bRet;
}

BOOL DWinAPI::SetConsoleWindowInfo(HANDLE hConsoleOutput, BOOL bAbsolute, const SMALL_RECT* lpConsoleWindow)
{
    BOOL bRet = ::SetConsoleWindowInfo(hConsoleOutput, bAbsolute, lpConsoleWindow);
    D_CHECK_BOOL("SetConsoleWindowInfo", bRet);
    return bRet;
}

DWORD DWinAPI::GetConsoleAliasW(LPWSTR lpSource, LPWSTR lpTargetBuffer, DWORD TargetBufferLength, LPWSTR lpExeName)
{
    DWORD dwRet = ::GetConsoleAliasW(lpSource, lpTargetBuffer, TargetBufferLength, lpExeName);
    D_CHECK_NOT_ZERO("GetConsoleAliasW", dwRet);
    return dwRet;
}

DWORD DWinAPI::GetConsoleAliasesW(LPWSTR lpAliasBuffer, DWORD AliasBufferLength, LPWSTR lpExeName)
{
    DWORD dwRet = ::GetConsoleAliasesW(lpAliasBuffer, AliasBufferLength, lpExeName);
    D_CHECK_NOT_ZERO("GetConsoleAliasesW", dwRet);
    return dwRet;
}

DWORD DWinAPI::GetConsoleAliasesLengthW(LPWSTR lpExeName)
{
    return ::GetConsoleAliasesLengthW(lpExeName);
}

DWORD DWinAPI::GetConsoleAliasExesW(LPWSTR lpExeNameBuffer, DWORD ExeNameBufferLength)
{
    DWORD dwRet = ::GetConsoleAliasExesW(lpExeNameBuffer, ExeNameBufferLength);
    D_CHECK_NOT_ZERO("GetConsoleAliasExesW", dwRet);
    return dwRet;
}

DWORD DWinAPI::GetConsoleAliasExesLengthW()
{
    return ::GetConsoleAliasExesLengthW();
}

UINT DWinAPI::GetConsoleCP()
{
    return ::GetConsoleCP();
}

BOOL DWinAPI::GetConsoleCursorInfo(HANDLE hConsoleOutput, PCONSOLE_CURSOR_INFO lpConsoleCursorInfo)
{
    BOOL bRet = ::GetConsoleCursorInfo(hConsoleOutput, lpConsoleCursorInfo);
    D_CHECK_BOOL("GetConsoleCursorInfo", bRet);
    return bRet;
}

BOOL DWinAPI::GetConsoleDisplayMode(LPDWORD lpModeFlags)
{
    BOOL bRet = ::GetConsoleDisplayMode(lpModeFlags);
    D_CHECK_BOOL("GetConsoleDisplayMode", bRet);
    return bRet;
}

COORD DWinAPI::GetConsoleFontSize(HANDLE hConsoleOutput, DWORD nFont)
{
    return ::GetConsoleFontSize(hConsoleOutput, nFont);
}

BOOL DWinAPI::GetConsoleHistoryInfo(PCONSOLE_HISTORY_INFO lpConsoleHistoryInfo)
{
    BOOL bRet = ::GetConsoleHistoryInfo(lpConsoleHistoryInfo);
    D_CHECK_BOOL("GetConsoleHistoryInfo", bRet);
    return bRet;
}

BOOL DWinAPI::GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode)
{
    BOOL bRet = ::GetConsoleMode(hConsoleHandle, lpMode);
    D_CHECK_BOOL("GetConsoleMode", bRet);
    return bRet;
}

DWORD DWinAPI::GetConsoleOriginalTitleW(LPWSTR lpConsoleTitle, DWORD nSize)
{
    DWORD dwRet = ::GetConsoleOriginalTitleW(lpConsoleTitle, nSize);
    D_CHECK_NOT_ZERO("GetConsoleOriginalTitleW", dwRet);
    return dwRet;
}

UINT DWinAPI::GetConsoleOutputCP()
{
    return ::GetConsoleOutputCP();
}

DWORD DWinAPI::GetConsoleProcessList(LPDWORD lpdwProcessList, DWORD dwProcessCount)
{
    DWORD dwRet = ::GetConsoleProcessList(lpdwProcessList, dwProcessCount);
    D_CHECK_NOT_ZERO("GetConsoleProcessList", dwRet);
    return dwRet;
}

BOOL DWinAPI::GetConsoleScreenBufferInfo(HANDLE hConsoleOutput, PCONSOLE_SCREEN_BUFFER_INFO lpConsoleScreenBufferInfo)
{
    // 同 SetConsoleTextAttribute: DLogger 写路径调用, 不经 DLogError 报错 (防递归).
    return ::GetConsoleScreenBufferInfo(hConsoleOutput, lpConsoleScreenBufferInfo);
}

BOOL DWinAPI::GetConsoleScreenBufferInfoEx(HANDLE hConsoleOutput,
                                           PCONSOLE_SCREEN_BUFFER_INFOEX lpConsoleScreenBufferInfoEx)
{
    BOOL bRet = ::GetConsoleScreenBufferInfoEx(hConsoleOutput, lpConsoleScreenBufferInfoEx);
    D_CHECK_BOOL("GetConsoleScreenBufferInfoEx", bRet);
    return bRet;
}

BOOL DWinAPI::GetConsoleSelectionInfo(PCONSOLE_SELECTION_INFO lpConsoleSelectionInfo)
{
    BOOL bRet = ::GetConsoleSelectionInfo(lpConsoleSelectionInfo);
    D_CHECK_BOOL("GetConsoleSelectionInfo", bRet);
    return bRet;
}

DWORD DWinAPI::GetConsoleTitleW(LPWSTR lpConsoleTitle, DWORD nSize)
{
    DWORD dwRet = ::GetConsoleTitleW(lpConsoleTitle, nSize);
    D_CHECK_NOT_ZERO("GetConsoleTitleW", dwRet);
    return dwRet;
}

HWND DWinAPI::GetConsoleWindow()
{
    return ::GetConsoleWindow();
}

#endif  // #if defined(BUILD_FOR_WINDOWS)
