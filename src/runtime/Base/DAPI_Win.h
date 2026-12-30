//
//  DAPI_Win.h — Windows 平台 API facade (从 DAPI.h 拆出)
//
//  目标1 收尾 (纯度): 把 DWinAPI + Win DScopedHook_* 从公共 DAPI.h 移出, 这样
//  DAPI.h 的 ~60 个 includer 不再被动看到 Win 平台类型。只有真正调 DWinAPI:: 的
//  .cpp (DAPI/DFile/DThread/DAsyncFile) include 本头。详见
//  runtime design notes。
//

#pragma once

#include "DAPI.h"

#if defined(BUILD_FOR_WINDOWS)

// ── Win SDK 头集中点 (从 DConfig_Win.h 迁来, 目标1 纯度: DConfig 零平台头) ──
// 只有真正调 Win32 API 的 .cpp (经 DAPI_Native.h include 本头) 才看到这些, 不再经
// DConfig.h → DTypes.h 漏给每个翻译单元。
#ifndef STRICT
#define STRICT 1
#endif
// shlobj.h 在部分 SDK 触发 4091 (Win XP SDK 遗留). 只对下面这组 SDK 头 push/pop, 不再整个 TU 关掉
// (之前 DConfig_Win.h + 本文件各一条裸 disable, 每个 Windows TU 都吞掉这条告警, 2026-09 收窄).
#pragma warning(push)
#pragma warning(disable : 4091)
#include <SDKDDKVer.h>
#include <winsock2.h>  // 必须在 windows.h 之前 (winsock.h 冲突)
#include <windows.h>
#include <Tlhelp32.h>  // Toolhelp (进程/线程/模块枚举)
#include <Sddl.h>      // ConvertStringSecurityDescriptorToSecurityDescriptorW
#include <Psapi.h>     // GetProcessMemoryInfo
#include <shlobj.h>    // Shell special folder paths
#include <shellapi.h>  // SHELLEXECUTEINFO / ShellExecuteExW / CommandLineToArgvW
#pragma warning(pop)
// winbase.h 的 Win16 遗物宏 `#define Yield()` (空展开) 会打碎 DCoroutine::Yield()。
#ifdef Yield
#undef Yield
#endif
// winuser.h 的 `#define DrawText DrawTextW` (USER/GDI 部分; WIN32_LEAN_AND_MEAN 不屏蔽)
// 会把 DreamUI 的 DUIRender::DrawText / DUIBackend::DrawText 方法名, 在**经 Dream.h 间接
// 吃到 windows.h 的消费者 TU** 里错改成 DrawTextW → 链接 unresolved (DreamUI 各 .cpp 自身
// undef 后导出的是 DrawText)。在 Win SDK 头汇总点统一 undef, 消费者不再需各自 workaround。
// (另两处已知撞名无需在此处理: wingdi `GetFreeSpace` 已靠 DRing 改名 GetFreeBytes 解决;
//  rpcndr `small` 仅撞某测试局部变量, 由该 .cpp 各自规避。)
#ifdef DrawText
#undef DrawText
#endif


// ----------------------------------------------------------------------------
// DWinAPI — Win32 API 的 1:1 包装. ~50 个方法分组:
//   - Error API: GetLastError / FormatMessageW
//   - String: MultiByteToWideChar / WideCharToMultiByte / IsTextUnicode
//   - Handle: CreateFile / Close / SetHandleInformation / Duplicate
//   - File IO: ReadFile / WriteFile / SetFilePointer / GetFileSize
//   - Process: GetCurrentProcess / GetCurrentProcessId / ExitProcess
//   - Thread: CreateThread / WaitForSingleObject / SetEvent
//   - Memory: HeapAlloc / VirtualAlloc / GetProcessHeap
//   - System: GetSystemInfo / GetSystemTimeAsFileTime / Sleep
//   - Socket (WS2_32): WSAStartup / socket / connect / send / recv
//   - Time hook: SetHook_GetSystemTimeAsFileTime / SetHook_Sleep / ClearAllHooks
//   - DScopedHook_*: RAII guard 自动 install/restore hook (单测用)
// 实现: 每个方法内部直接 ::Win32API + check return + log on error.
//
// SetHook 机制: 测试时用 mock 函数替换系统时钟 / 文件读写, 不依赖真实 OS.
// 例:
//   DScopedHook_Sleep guard(FakeSleep);   // 接管 Sleep
//   work();                               // 任何 SleepMs 都走 FakeSleep
//   // guard 析构自动 restore
// ----------------------------------------------------------------------------
class DAPI DWinAPI
{
public:
    //Error API
    static DWORD DX86_STDCALL GetLastError();
    static void DX86_STDCALL SetLastError(DWORD dwErrCode);
    static int DX86_STDCALL WSAGetLastError();
    static DWORD DX86_STDCALL FormatMessageW(DWORD dwFlags, LPCVOID lpSource, DWORD dwMessageId, DWORD dwLanguageId,
                                             LPWSTR lpBuffer, DWORD nSize, va_list* Arguments);

    //String API
    static int DX86_STDCALL MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCSTR lpMultiByteStr, int cbMultiByte,
                                                LPWSTR lpWideCharStr, int cchWideChar);
    static int DX86_STDCALL WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr, int cchWideChar,
                                                LPSTR lpMultiByteStr, int cbMultiByte, LPCSTR lpDefaultChar,
                                                LPBOOL lpUsedDefaultChar);
    static BOOL DX86_STDCALL IsTextUnicode(CONST VOID* pBuffer, int cb, LPINT lpi);

    //Handle API
    static BOOL DX86_STDCALL SetHandleInformation(HANDLE hObject, DWORD dwMask, DWORD dwFlags);
    static BOOL DX86_STDCALL CreatePipe(PHANDLE hReadPipe, PHANDLE hWritePipe, LPSECURITY_ATTRIBUTES lpPipeAttributes,
                                        DWORD nSize);
    static BOOL DX86_STDCALL GetHandleInformation(HANDLE hObject, LPDWORD lpdwFlags);
    static BOOL DX86_STDCALL DuplicateHandle(HANDLE hSourceProcessHandle, HANDLE hSourceHandle,
                                             HANDLE hTargetProcessHandle, LPHANDLE lpTargetHandle,
                                             DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions);

    static HANDLE DX86_STDCALL CreateBoundaryDescriptorW(LPCWSTR Name, ULONG Flags);
    static VOID DX86_STDCALL DeleteBoundaryDescriptor(HANDLE BoundaryDescriptor);
    static BOOL DX86_STDCALL AddSIDToBoundaryDescriptor(HANDLE* BoundaryDescriptor, PSID RequiredSid);

    static HANDLE DX86_STDCALL CreatePrivateNamespaceW(LPSECURITY_ATTRIBUTES lpPrivateNamespaceAttributes,
                                                       LPVOID lpBoundaryDescriptor, LPCWSTR lpAliasPrefix);
    static BOOLEAN DX86_STDCALL ClosePrivateNamespace(HANDLE Handle, ULONG Flags);
    static BOOL DX86_STDCALL ConvertStringSecurityDescriptorToSecurityDescriptorW(
        LPCWSTR StringSecurityDescriptor, DWORD StringSDRevision, PSECURITY_DESCRIPTOR* SecurityDescriptor,
        PULONG SecurityDescriptorSize);

    //Process API
    static VOID DX86_STDCALL GetStartupInfoW(LPSTARTUPINFO lpStartupInfo);
    static LPWSTR DX86_STDCALL GetCommandLineW();
    static LPWSTR* DX86_STDCALL CommandLineToArgvW(LPCWSTR lpCmdLine, int* pNumArgs);

    static LPWCH DX86_STDCALL GetEnvironmentStringsW();
    static BOOL DX86_STDCALL FreeEnvironmentStringsW(LPWCH lpszEnvironmentBlock);
    static DWORD DX86_STDCALL GetEnvironmentVariableW(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize);
    static DWORD DX86_STDCALL ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize);
    static BOOL DX86_STDCALL SetEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpValue);

    static UINT DX86_STDCALL SetErrorMode(UINT uMode);
    static BOOL DX86_STDCALL SetThreadErrorMode(DWORD dwNewMode, LPDWORD lpOldMode);

    // 卷信息 (DVolume 用)。纯转发: 空光驱 / 断开的网络盘让这几个返回失败是预期结果之一,
    // Debug 下也不记错误日志 (不然枚举一次盘就刷一屏)。
    static UINT DX86_STDCALL GetDriveTypeW(LPCWSTR lpRootPathName);
    static DWORD DX86_STDCALL GetLogicalDrives();
    static BOOL DX86_STDCALL GetDiskFreeSpaceExW(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller,
                                                 PULARGE_INTEGER lpTotalNumberOfBytes,
                                                 PULARGE_INTEGER lpTotalNumberOfFreeBytes);
    static BOOL DX86_STDCALL GetVolumeInformationW(LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer,
                                                   DWORD nVolumeNameSize, LPDWORD lpVolumeSerialNumber,
                                                   LPDWORD lpMaximumComponentLength, LPDWORD lpFileSystemFlags,
                                                   LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);
    static BOOL DX86_STDCALL GetVolumePathNameW(LPCWSTR lpszFileName, LPWSTR lpszVolumePathName, DWORD cchBufferLength);
    static UINT DX86_STDCALL GetSystemWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize);

    static DWORD DX86_STDCALL GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer);
    static BOOL DX86_STDCALL SetCurrentDirectoryW(LPCWSTR lpPathName);

    static DWORD DX86_STDCALL GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer,
                                               LPWSTR* lpFilePart);
    static BOOL DX86_STDCALL VerifyVersionInfoW(LPOSVERSIONINFOEX lpVersionInfo, DWORD dwTypeMask,
                                                DWORDLONG dwlConditionMask);

    //Process API
    static BOOL DX86_STDCALL CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                            LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                            LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles,
                                            DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
                                            LPSTARTUPINFO lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation);
    static BOOL DX86_STDCALL InitializeProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList,
                                                               DWORD dwAttributeCount, DWORD dwFlags, PSIZE_T lpSize);
    static BOOL DX86_STDCALL UpdateProcThreadAttribute(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList, DWORD dwFlags,
                                                       DWORD_PTR Attribute, PVOID lpValue, SIZE_T cbSize,
                                                       PVOID lpPreviousValue, PSIZE_T lpReturnSize);
    static VOID DX86_STDCALL DeleteProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList);
    static VOID DX86_STDCALL ExitProcess(UINT uExitCode);
    static BOOL DX86_STDCALL TerminateProcess(HANDLE hProcess, UINT uExitCode);
    static BOOL DX86_STDCALL GetExitCodeProcess(HANDLE hProcess, LPDWORD lpExitCode);

    static BOOL DX86_STDCALL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
    static BOOL DX86_STDCALL GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
                                                 LPVOID TokenInformation, DWORD TokenInformationLength,
                                                 PDWORD ReturnLength);
    static BOOL DX86_STDCALL CreateWellKnownSid(WELL_KNOWN_SID_TYPE WellKnownSidType, PSID DomainSid, PSID pSid,
                                                DWORD* cbSid);
    static BOOL DX86_STDCALL CheckTokenMembership(HANDLE TokenHandle, PSID SidToCheck, PBOOL IsMember);
    static HANDLE DX86_STDCALL GetCurrentProcess();
    static DWORD DX86_STDCALL GetCurrentProcessId();
    static BOOL DX86_STDCALL ProcessIdToSessionId(DWORD dwProcessId, DWORD* pSessionId);
    static HANDLE DX86_STDCALL OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId);
    static BOOL DX86_STDCALL GetProcessTimes(HANDLE hProcess, LPFILETIME lpCreationTime, LPFILETIME lpExitTime,
                                             LPFILETIME lpKernelTime, LPFILETIME lpUserTime);
    static BOOL DX86_STDCALL GetProcessIoCounters(HANDLE hProcess, PIO_COUNTERS lpIoCounters);
    static BOOL DX86_STDCALL QueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags, LPWSTR lpExeName,
                                                        PDWORD lpdwSize);

    //PSAPI(need Vista)
    //static DWORD DX86_STDCALL K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize);
    //static DWORD DX86_STDCALL K32GetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize);
    //static BOOL  DX86_STDCALL K32EnumProcesses(DWORD* pProcessIds, DWORD cb, DWORD* pBytesReturned);
    //static BOOL  DX86_STDCALL K32GetProcessMemoryInfo(HANDLE Process, PPROCESS_MEMORY_COUNTERS ppsmemCounters, DWORD cb);

    //Shell API
    static BOOL DX86_STDCALL ShellExecuteExW(LPSHELLEXECUTEINFO lpExecInfo);
    static BOOL DX86_STDCALL IsUserAnAdmin();

    //Job API
    static BOOL DX86_STDCALL IsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle, PBOOL Result);
    static HANDLE DX86_STDCALL CreateJobObjectW(LPSECURITY_ATTRIBUTES lpJobAttributes, LPCWSTR lpName);
    static BOOL DX86_STDCALL SetInformationJobObject(HANDLE hJob, JOBOBJECTINFOCLASS JobObjectInfoClass,
                                                     LPVOID lpJobObjectInfo, DWORD cbJobObjectInfoLength);
    static BOOL DX86_STDCALL AssignProcessToJobObject(HANDLE hJob, HANDLE hProcess);
    static HANDLE DX86_STDCALL OpenJobObjectW(DWORD dwDesiredAccess, BOOL bInheritHandles, LPCWSTR lpName);
    static BOOL DX86_STDCALL UserHandleGrantAccess(HANDLE hUserHandle, HANDLE hJob, BOOL bGrant);
    static BOOL DX86_STDCALL QueryInformationJobObject(HANDLE hJob, JOBOBJECTINFOCLASS JobObjectInfoClass,
                                                       LPVOID lpJobObjectInfo, DWORD cbJobObjectInfoLength,
                                                       LPDWORD lpReturnLength);
    static BOOL DX86_STDCALL TerminateJobObject(HANDLE hJob, UINT uExitCode);

    //Thread API
    static HANDLE DX86_STDCALL CreateThread(LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize,
                                            LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter,
                                            DWORD dwCreationFlags, LPDWORD lpThreadId);
    static VOID DX86_STDCALL ExitThread(DWORD dwExitCode);
    static BOOL DX86_STDCALL TerminateThread(HANDLE hThread, DWORD dwExitCode);
    static BOOL DX86_STDCALL GetExitCodeThread(HANDLE hThread, LPDWORD lpExitCode);
    static HANDLE DX86_STDCALL GetCurrentThread();
    static DWORD DX86_STDCALL GetCurrentThreadId();
    static BOOL DX86_STDCALL GetThreadTimes(HANDLE hThread, LPFILETIME lpCreationTime, LPFILETIME lpExitTime,
                                            LPFILETIME lpKernelTime, LPFILETIME lpUserTime);
    static BOOL DX86_STDCALL GetSystemTimeAdjustment(PDWORD lpTimeAdjustment, PDWORD lpTimeIncrement,
                                                     PBOOL lpTimeAdjustmentDisabled);
    static VOID DX86_STDCALL GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime);
    static VOID DX86_STDCALL GetLocalTime(LPSYSTEMTIME lpSystemTime);
    static BOOL DX86_STDCALL QueryPerformanceCounter(LARGE_INTEGER* lpPerformanceCount);
    static BOOL DX86_STDCALL QueryPerformanceFrequency(LARGE_INTEGER* lpFrequency);
    static DWORD DX86_STDCALL GetTickCount();
    static ULONGLONG DX86_STDCALL GetTickCount64();
    static VOID DX86_STDCALL DebugBreak();
    static int* errno_ptr();  // CRT _errno()
    static DWORD DX86_STDCALL SuspendThread(HANDLE hThread);
    static DWORD DX86_STDCALL ResumeThread(HANDLE hThread);
    static BOOL DX86_STDCALL GetThreadContext(HANDLE hThread, LPCONTEXT lpContext);
    static VOID DX86_STDCALL RtlCaptureContext(PCONTEXT ContextRecord);
    static VOID DX86_STDCALL Sleep(DWORD dwMilliseconds);
    static BOOL DX86_STDCALL SwitchToThread();

    //User Sync API
    static void DX86_STDCALL InitializeCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    static void DX86_STDCALL DeleteCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    static void DX86_STDCALL EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    static void DX86_STDCALL LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    static BOOL DX86_STDCALL InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION lpCriticalSection,
                                                                   DWORD dwSpinCount);
    static DWORD DX86_STDCALL SetCriticalSectionSpinCount(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount);
    static BOOL DX86_STDCALL TryEnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);

    static VOID DX86_STDCALL InitializeSRWLock(PSRWLOCK SRWLock);
    static VOID DX86_STDCALL AcquireSRWLockExclusive(PSRWLOCK SRWLock);
    static BOOLEAN DX86_STDCALL TryAcquireSRWLockExclusive(PSRWLOCK SRWLock);
    static VOID DX86_STDCALL ReleaseSRWLockExclusive(PSRWLOCK SRWLock);
    static VOID DX86_STDCALL AcquireSRWLockShared(PSRWLOCK SRWLock);
    static BOOLEAN DX86_STDCALL TryAcquireSRWLockShared(PSRWLOCK SRWLock);
    static VOID DX86_STDCALL ReleaseSRWLockShared(PSRWLOCK SRWLock);

    static VOID DX86_STDCALL InitializeConditionVariable(PCONDITION_VARIABLE ConditionVariable);
    static BOOL DX86_STDCALL SleepConditionVariableCS(PCONDITION_VARIABLE ConditionVariable,
                                                      PCRITICAL_SECTION CriticalSection, DWORD dwMilliseconds);
    static BOOL DX86_STDCALL SleepConditionVariableSRW(PCONDITION_VARIABLE ConditionVariable, PSRWLOCK SRWLock,
                                                       DWORD dwMilliseconds, ULONG Flags);
    static VOID DX86_STDCALL WakeConditionVariable(PCONDITION_VARIABLE ConditionVariable);
    static VOID DX86_STDCALL WakeAllConditionVariable(PCONDITION_VARIABLE ConditionVariable);

    //Kernel Sync API
    static HANDLE DX86_STDCALL CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset,
                                            BOOL bInitialState, LPCWSTR lpName);
    static HANDLE DX86_STDCALL CreateEventExW(LPSECURITY_ATTRIBUTES lpEventAttributes, LPCWSTR lpName, DWORD dwFlags,
                                              DWORD dwDesiredAccess);
    static HANDLE DX86_STDCALL OpenEventW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName);
    static BOOL DX86_STDCALL SetEvent(HANDLE hEvent);
    static BOOL DX86_STDCALL ResetEvent(HANDLE hEvent);
    static BOOL DX86_STDCALL PulseEvent(HANDLE hEvent);

    static HANDLE DX86_STDCALL CreateWaitableTimerW(LPSECURITY_ATTRIBUTES lpTimerAttributes, BOOL bManualReset,
                                                    LPCWSTR lpTimerName);
    static HANDLE DX86_STDCALL CreateWaitableTimerExW(LPSECURITY_ATTRIBUTES lpTimerAttributes, LPCWSTR lpTimerName,
                                                      DWORD dwFlags, DWORD dwDesiredAccess);
    static BOOL DX86_STDCALL SetWaitableTimer(HANDLE hTimer, const LARGE_INTEGER* pDueTime, LONG lPeriod,
                                              PTIMERAPCROUTINE pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine,
                                              BOOL fResume);
    static BOOL DX86_STDCALL CancelWaitableTimer(HANDLE hTimer);
    static DWORD DX86_STDCALL WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
    static DWORD DX86_STDCALL WaitForMultipleObjects(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                                     DWORD dwMilliseconds);

    static HANDLE DX86_STDCALL CreateSemaphoreW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount,
                                                LONG lMaximumCount, LPCWSTR lpName);
    static HANDLE DX86_STDCALL CreateSemaphoreExW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount,
                                                  LONG lMaximumCount, LPCWSTR lpName, DWORD dwFlags,
                                                  DWORD dwDesiredAccess);
    static HANDLE DX86_STDCALL OpenSemaphoreW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName);
    static BOOL DX86_STDCALL ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount, LPLONG lpPreviousCount);

    static HANDLE DX86_STDCALL CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner,
                                            LPCWSTR lpName);
    static HANDLE DX86_STDCALL CreateMutexExW(LPSECURITY_ATTRIBUTES lpMutexAttributes, LPCWSTR lpName, DWORD dwFlags,
                                              DWORD dwDesiredAccess);
    static HANDLE DX86_STDCALL OpenMutexW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName);
    static BOOL DX86_STDCALL ReleaseMutex(HANDLE hMutex);

    static DWORD DX86_STDCALL WaitForInputIdle(HANDLE hProcess, DWORD dwMilliseconds);
    static DWORD DX86_STDCALL MsgWaitForMultipleObjects(DWORD nCount, LPHANDLE pHandles, BOOL fWaitAll,
                                                        DWORD dwMilliseconds, DWORD dwWakeMask);
    static DWORD DX86_STDCALL MsgWaitForMultipleObjectsEx(DWORD nCount, const HANDLE* pHandles, DWORD dwMilliseconds,
                                                          DWORD dwWakeMask, DWORD dwFlags);
    static BOOL DX86_STDCALL WaitForDebugEvent(LPDEBUG_EVENT lpDebugEvent, DWORD dwMilliseconds);
    static DWORD DX86_STDCALL SignalObjectAndWait(HANDLE hObjectToSignal, HANDLE hObjectToWaitOn, DWORD dwMilliseconds,
                                                  BOOL bAlertable);

    //File API
    static BOOL DX86_STDCALL SetCommConfig(HANDLE hCommDev, LPCOMMCONFIG lpCC, DWORD dwSize);
    static BOOL DX86_STDCALL SetMailslotInfo(HANDLE hMailslot, DWORD lReadTimeout);
    static DWORD DX86_STDCALL GetFileType(HANDLE hFile);
    static DWORD DX86_STDCALL GetCompressedFileSizeW(LPCWSTR lpFileName, LPDWORD lpFileSizeHigh);

    static HANDLE DX86_STDCALL CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                           LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
                                           DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
    static HANDLE DX86_STDCALL CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                           LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
                                           DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
    static BOOL DX86_STDCALL FlushViewOfFile(LPCVOID lpBaseAddress, SIZE_T dwNumberOfBytesToFlush);
    // 用户路径一律走 W 版 (Dream 路径约定是 UTF-8; A 版按系统 ANSI 代码页解释,
    // 简中机器 = GBK, 中文路径必挂)。A 版仅留给"OS 给什么就还什么"的自洽场景
    // (如 GetTempFileNameA 产出的临时文件名) 和内部拼的纯 ASCII 设备名。
    static BOOL DX86_STDCALL DeleteFileA(LPCSTR lpFileName);
    static BOOL DX86_STDCALL DeleteFileW(LPCWSTR lpFileName);
    static BOOL DX86_STDCALL MoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName);
    static BOOL DX86_STDCALL MoveFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName);
    static BOOL DX86_STDCALL MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags);
    // FILETIME / SYSTEMTIME 互转 (DTime 用)
    static BOOL DX86_STDCALL FileTimeToLocalFileTime(const FILETIME* lpFileTime, LPFILETIME lpLocalFileTime);
    static BOOL DX86_STDCALL FileTimeToSystemTime(const FILETIME* lpFileTime, LPSYSTEMTIME lpSystemTime);
    static BOOL DX86_STDCALL SystemTimeToFileTime(const SYSTEMTIME* lpSystemTime, LPFILETIME lpFileTime);
    static BOOL DX86_STDCALL SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
                                                             const SYSTEMTIME* lpUniversalTime,
                                                             LPSYSTEMTIME lpLocalTime);
    static BOOL DX86_STDCALL TzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
                                                             const SYSTEMTIME* lpLocalTime,
                                                             LPSYSTEMTIME lpUniversalTime);
    static BOOL DX86_STDCALL ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
                                      LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped);
    static BOOL DX86_STDCALL WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite,
                                       LPDWORD lpNumberOfBytesWritten, LPOVERLAPPED lpOverlapped);
    static BOOL DX86_STDCALL GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize);
    static BOOL DX86_STDCALL SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove,
                                              PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod);
    static BOOL DX86_STDCALL SetEndOfFile(HANDLE hFile);
    static BOOL DX86_STDCALL FlushFileBuffers(HANDLE hFile);
    static BOOL DX86_STDCALL DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer,
                                             DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize,
                                             LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped);
    static BOOL DX86_STDCALL CloseHandle(HANDLE hObject);
    static HANDLE DX86_STDCALL GetStdHandle(DWORD nStdHandle);
    static BOOL DX86_STDCALL CancelSynchronousIo(HANDLE hThread);

    //Async I/O API
    static DWORD DX86_STDCALL WaitForMultipleObjectsEx(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                                       DWORD dwMilliseconds, BOOL bAlertable);
    static BOOL DX86_STDCALL CancelIo(HANDLE hFile);
    static BOOL DX86_STDCALL CancelIoEx(HANDLE hFile, LPOVERLAPPED lpOverlapped);
    static BOOL DX86_STDCALL SetFileCompletionNotificationModes(HANDLE FileHandle, UCHAR Flags);
    static BOOL DX86_STDCALL GetOverlappedResult(HANDLE hFile, LPOVERLAPPED lpOverlapped,
                                                 LPDWORD lpNumberOfBytesTransferred, BOOL bWait);
    static BOOL DX86_STDCALL ReadFileEx(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
                                        LPOVERLAPPED lpOverlapped, LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
    static BOOL DX86_STDCALL WriteFileEx(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite,
                                         LPOVERLAPPED lpOverlapped,
                                         LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
    static DWORD DX86_STDCALL QueueUserAPC(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData);

    //Thread Pool API
    static BOOL DX86_STDCALL TrySubmitThreadpoolCallback(PTP_SIMPLE_CALLBACK pfns, PVOID pv, PTP_CALLBACK_ENVIRON pcbe);

    static PTP_WORK DX86_STDCALL CreateThreadpoolWork(PTP_WORK_CALLBACK pfnwk, PVOID pv, PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL SubmitThreadpoolWork(PTP_WORK pwk);
    static VOID DX86_STDCALL WaitForThreadpoolWorkCallbacks(PTP_WORK pwk, BOOL fCancelPendingCallbacks);
    static VOID DX86_STDCALL CloseThreadpoolWork(PTP_WORK pwk);

    static PTP_TIMER DX86_STDCALL CreateThreadpoolTimer(PTP_TIMER_CALLBACK pfnti, PVOID pv, PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL SetThreadpoolTimer(PTP_TIMER pti, PFILETIME pftDueTime, DWORD msPeriod,
                                                DWORD msWindowLength);
    static BOOL DX86_STDCALL IsThreadpoolTimerSet(PTP_TIMER pti);
    static VOID DX86_STDCALL WaitForThreadpoolTimerCallbacks(PTP_TIMER pti, BOOL fCancelPendingCallbacks);
    static VOID DX86_STDCALL CloseThreadpoolTimer(PTP_TIMER pti);

    static PTP_WAIT DX86_STDCALL CreateThreadpoolWait(PTP_WAIT_CALLBACK pfnwa, PVOID pv, PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL SetThreadpoolWait(PTP_WAIT pwa, HANDLE h, PFILETIME pftTimeout);
    static VOID DX86_STDCALL WaitForThreadpoolWaitCallbacks(PTP_WAIT pwa, BOOL fCancelPendingCallbacks);
    static VOID DX86_STDCALL CloseThreadpoolWait(PTP_WAIT pwa);

    static PTP_IO DX86_STDCALL CreateThreadpoolIo(HANDLE fl, PTP_WIN32_IO_CALLBACK pfnio, PVOID pv,
                                                  PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL StartThreadpoolIo(PTP_IO pio);
    static VOID DX86_STDCALL CancelThreadpoolIo(PTP_IO pio);
    static VOID DX86_STDCALL CloseThreadpoolIo(PTP_IO pio);
    static VOID DX86_STDCALL WaitForThreadpoolIoCallbacks(PTP_IO pio, BOOL fCancelPendingCallbacks);

    static VOID DX86_STDCALL LeaveCriticalSectionWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, PCRITICAL_SECTION pcs);
    static VOID DX86_STDCALL ReleaseMutexWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HANDLE mut);
    static VOID DX86_STDCALL ReleaseSemaphoreWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HANDLE sem, DWORD crel);
    static VOID DX86_STDCALL SetEventWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HANDLE evt);
    static VOID DX86_STDCALL FreeLibraryWhenCallbackReturns(PTP_CALLBACK_INSTANCE pci, HMODULE mod);
    static BOOL DX86_STDCALL CallbackMayRunLong(PTP_CALLBACK_INSTANCE pci);
    static VOID DX86_STDCALL DisassociateCurrentThreadFromCallback(PTP_CALLBACK_INSTANCE pci);

    static PTP_POOL DX86_STDCALL CreateThreadpool(PVOID reserved);
    static BOOL DX86_STDCALL SetThreadpoolThreadMinimum(PTP_POOL ptpp, DWORD cthrdMic);
    static VOID DX86_STDCALL SetThreadpoolThreadMaximum(PTP_POOL ptpp, DWORD cthrdMost);
    static VOID DX86_STDCALL CloseThreadpool(PTP_POOL ptpp);
    static VOID DX86_STDCALL InitializeThreadpoolEnvironment(PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL DestroyThreadpoolEnvironment(PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL SetThreadpoolCallbackPool(PTP_CALLBACK_ENVIRON pcbe, PTP_POOL ptpp);
    static VOID DX86_STDCALL SetThreadpoolCallbackRunsLong(PTP_CALLBACK_ENVIRON pcbe);
    static VOID DX86_STDCALL SetThreadpoolCallbackLibrary(PTP_CALLBACK_ENVIRON pcbe, PVOID mod);

    static PTP_CLEANUP_GROUP DX86_STDCALL CreateThreadpoolCleanupGroup();
    static VOID DX86_STDCALL SetThreadpoolCallbackCleanupGroup(PTP_CALLBACK_ENVIRON pcbe, PTP_CLEANUP_GROUP ptpcg,
                                                               PTP_CLEANUP_GROUP_CANCEL_CALLBACK pfng);
    static VOID CALLBACK CleanupGroupCancelCallback(PVOID ObjectContext, PVOID CleanupContext);
    static VOID DX86_STDCALL CloseThreadpoolCleanupGroupMembers(PTP_CLEANUP_GROUP ptpcg, BOOL fCancelPendingCallbacks,
                                                                PVOID pvCleanupContext);
    static VOID DX86_STDCALL CloseThreadpoolCleanupGroup(PTP_CLEANUP_GROUP ptpcg);

    //Fiber API
    static LPVOID DX86_STDCALL ConvertThreadToFiber(LPVOID lpParameter);
    static LPVOID DX86_STDCALL ConvertThreadToFiberEx(LPVOID lpParameter, DWORD dwFlags);
    static LPVOID DX86_STDCALL CreateFiber(SIZE_T dwStackSize, LPFIBER_START_ROUTINE lpStartAddress,
                                           LPVOID lpParameter);
    static LPVOID DX86_STDCALL CreateFiberEx(SIZE_T dwStackCommitSize, SIZE_T dwStackReserveSize, DWORD dwFlags,
                                             LPFIBER_START_ROUTINE lpStartAddress, LPVOID lpParameter);
    static VOID DX86_STDCALL SwitchToFiber(LPVOID lpFiber);
    static VOID DX86_STDCALL DeleteFiber(LPVOID lpFiber);
    static DWORD DX86_STDCALL FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback);
    static BOOL DX86_STDCALL FlsFree(DWORD dwFlsIndex);
    static PVOID DX86_STDCALL FlsGetValue(DWORD dwFlsIndex);
    static BOOL DX86_STDCALL FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData);
    static BOOL DX86_STDCALL IsThreadAFiber();
    static LPVOID DX86_STDCALL GetCurrentFiber();
    static LPVOID DX86_STDCALL GetFiberData();

    //SysInfo API
    static DWORD DX86_STDCALL GetCurrentProcessorNumber();
    static void DX86_STDCALL GetSystemInfo(LPSYSTEM_INFO lpSystemInfo);
    static BOOL DX86_STDCALL GetLogicalProcessorInformation(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION Buffer,
                                                            PDWORD ReturnLength);
    static BOOL DX86_STDCALL IsWow64Process(HANDLE hProcess, PBOOL Wow64Process);
    static void DX86_STDCALL GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo);
    static BOOL DX86_STDCALL GlobalMemoryStatusEx(LPMEMORYSTATUSEX lpBuffer);
    static BOOL DX86_STDCALL GetNumaProcessorNode(UCHAR Processor, PUCHAR NodeNumber);
    static BOOL DX86_STDCALL GetNumaHighestNodeNumber(PULONG HighestNodeNumber);
    static BOOL DX86_STDCALL GetNumaNodeProcessorMask(UCHAR Node, PULONGLONG ProcessorMask);

    //Virtual Memory API
    static SIZE_T DX86_STDCALL VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength);
    static SIZE_T DX86_STDCALL VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer,
                                              SIZE_T dwLength);
    static LPVOID DX86_STDCALL VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
    static LPVOID DX86_STDCALL VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType,
                                              DWORD flProtect);
    static LPVOID DX86_STDCALL VirtualAllocExNuma(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
                                                  DWORD flAllocationType, DWORD flProtect, DWORD nndPreferred);
    static SIZE_T DX86_STDCALL GetLargePageMinimum();
    static BOOL DX86_STDCALL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
    static BOOL DX86_STDCALL VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
    static BOOL DX86_STDCALL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect);
    static BOOL DX86_STDCALL VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect,
                                              PDWORD lpflOldProtect);
    static BOOL DX86_STDCALL VirtualLock(LPVOID lpAddress, SIZE_T dwSize);
    static BOOL DX86_STDCALL VirtualUnlock(LPVOID lpAddress, SIZE_T dwSize);
    static BOOL DX86_STDCALL AllocateUserPhysicalPages(HANDLE hProcess, PULONG_PTR NumberOfPages,
                                                       PULONG_PTR UserPfnArray);
    static BOOL DX86_STDCALL MapUserPhysicalPages(PVOID lpAddress, ULONG_PTR NumberOfPages, PULONG_PTR UserPfnArray);
    static BOOL DX86_STDCALL FreeUserPhysicalPages(HANDLE hProcess, PULONG_PTR NumberOfPages, PULONG_PTR UserPfnArray);

    //File Mapping API
    static HANDLE DX86_STDCALL CreateFileMappingW(HANDLE hFile, LPSECURITY_ATTRIBUTES lpAttributes, DWORD flProtect,
                                                  DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName);
    static LPVOID DX86_STDCALL MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh,
                                             DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap);
    static LPVOID DX86_STDCALL MapViewOfFileEx(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh,
                                               DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap,
                                               LPVOID lpBaseAddress);
    static BOOL DX86_STDCALL UnmapViewOfFile(LPCVOID lpBaseAddress);

    //Heap API
    static HANDLE DX86_STDCALL GetProcessHeap();
    static HANDLE DX86_STDCALL HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize);
    static LPVOID DX86_STDCALL HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
    static LPVOID DX86_STDCALL HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes);
    static SIZE_T DX86_STDCALL HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem);
    static BOOL DX86_STDCALL HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
    static BOOL DX86_STDCALL HeapDestroy(HANDLE hHeap);
    static BOOL DX86_STDCALL HeapSetInformation(HANDLE HeapHandle, HEAP_INFORMATION_CLASS HeapInformationClass,
                                                PVOID HeapInformation, SIZE_T HeapInformationLength);
    static BOOL DX86_STDCALL HeapQueryInformation(HANDLE HeapHandle, HEAP_INFORMATION_CLASS HeapInformationClass,
                                                  PVOID HeapInformation, SIZE_T HeapInformationLength,
                                                  PSIZE_T ReturnLength);

    static BOOL DX86_STDCALL Heap32First(LPHEAPENTRY32 lphe, DWORD th32ProcessID, ULONG_PTR th32HeapID);
    static BOOL DX86_STDCALL Heap32Next(LPHEAPENTRY32 lphe);
    static BOOL DX86_STDCALL Heap32ListFirst(HANDLE hSnapshot, LPHEAPLIST32 lphl);
    static BOOL DX86_STDCALL Heap32ListNext(HANDLE hSnapshot, LPHEAPLIST32 lphl);
    static DWORD DX86_STDCALL GetProcessHeaps(DWORD NumberOfHeaps, PHANDLE ProcessHeaps);
    static BOOL DX86_STDCALL HeapValidate(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem);
    static SIZE_T DX86_STDCALL HeapCompact(HANDLE hHeap, DWORD dwFlags);
    static BOOL DX86_STDCALL HeapLock(HANDLE hHeap);
    static BOOL DX86_STDCALL HeapUnlock(HANDLE hHeap);
    static BOOL DX86_STDCALL HeapWalk(HANDLE hHeap, LPPROCESS_HEAP_ENTRY lpEntry);

    //Local API, Alloc from Default Heap
    static HLOCAL DX86_STDCALL LocalAlloc(UINT uFlags, SIZE_T uBytes);
    static UINT DX86_STDCALL LocalFlags(HLOCAL hMem);
    static UINT DX86_STDCALL LocalSize(HLOCAL hMem);
    static HLOCAL DX86_STDCALL LocalReAlloc(HLOCAL hMem, SIZE_T uBytes, UINT uFlags);
    static LPVOID DX86_STDCALL LocalLock(HLOCAL hMem);
    static BOOL DX86_STDCALL LocalUnlock(HLOCAL hMem);
    static HLOCAL DX86_STDCALL LocalFree(HLOCAL hMem);

    //Global API, Alloc from Default Heap
    static HGLOBAL DX86_STDCALL GlobalAlloc(UINT uFlags, SIZE_T dwBytes);
    static UINT DX86_STDCALL GlobalFlags(HGLOBAL hMem);
    static SIZE_T DX86_STDCALL GlobalSize(HGLOBAL hMem);
    static HGLOBAL DX86_STDCALL GlobalReAlloc(HGLOBAL hMem, SIZE_T dwBytes, UINT uFlags);
    static LPVOID DX86_STDCALL GlobalLock(HGLOBAL hMem);
    static BOOL DX86_STDCALL GlobalUnlock(HGLOBAL hMem);
    static HGLOBAL DX86_STDCALL GlobalFree(HGLOBAL hMem);

    //Dll
    static HMODULE DX86_STDCALL LoadLibraryW(LPCWSTR lpFileName);
    static HMODULE DX86_STDCALL LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
    static BOOL DX86_STDCALL FreeLibrary(HMODULE hModule);
    static VOID DX86_STDCALL FreeLibraryAndExitThread(HMODULE hModule, DWORD dwExitCode);
    static HMODULE DX86_STDCALL GetModuleHandleW(LPCWSTR lpModuleName);
    static BOOL DX86_STDCALL GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule);
    static DWORD DX86_STDCALL GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize);
    static UINT DX86_STDCALL GetSystemDirectoryW(LPWSTR lpBuffer, UINT uSize);
    static UINT DX86_STDCALL GetWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize);
    static DWORD DX86_STDCALL GetTempPathA(DWORD nBufferLength, LPSTR lpBuffer);
    static DWORD DX86_STDCALL GetTempPathW(DWORD nBufferLength, LPWSTR lpBuffer);
    static DWORD DX86_STDCALL GetShortPathNameW(LPCWSTR lpszLongPath, LPWSTR lpszShortPath, DWORD cchBuffer);
    // SHGetSpecialFolderLocation / SHGetPathFromIDListW 来自 <shlobj.h>;
    // LPITEMIDLIST / HRESULT 类型透传自 DConfig_Win.h.
    static HRESULT DX86_STDCALL SHGetSpecialFolderLocation(HWND hwndOwner, int nFolder, LPITEMIDLIST* ppidl);
    static BOOL DX86_STDCALL SHGetPathFromIDListW(LPCITEMIDLIST pidl, LPWSTR pszPath);
    static FARPROC DX86_STDCALL GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
    static BOOL DX86_STDCALL DisableThreadLibraryCalls(HMODULE hModule);

    //TLS API
    static DWORD DX86_STDCALL TlsAlloc();
    static BOOL DX86_STDCALL TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue);
    static LPVOID DX86_STDCALL TlsGetValue(DWORD dwTlsIndex);
    static BOOL DX86_STDCALL TlsFree(DWORD dwTlsIndex);

    //Dll inject
    static HHOOK DX86_STDCALL SetWindowsHookExW(int idHook, HOOKPROC lpfn, HINSTANCE hMod, DWORD dwThreadId);
    static BOOL DX86_STDCALL UnhookWindowsHookEx(HHOOK hhk);
    static HANDLE DX86_STDCALL CreateRemoteThread(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                                  SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress,
                                                  LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);
    static BOOL DX86_STDCALL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize,
                                               SIZE_T* lpNumberOfBytesRead);
    static BOOL DX86_STDCALL WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize,
                                                SIZE_T* lpNumberOfBytesWritten);

    //Console API
    static BOOL DX86_STDCALL WriteConsoleW(HANDLE hConsoleOutput, const VOID* lpBuffer, DWORD nNumberOfCharsToWrite,
                                           LPDWORD lpNumberOfCharsWritten, LPVOID lpReserved);
    static BOOL DX86_STDCALL WriteConsoleInputW(HANDLE hConsoleInput, const INPUT_RECORD* lpBuffer, DWORD nLength,
                                                LPDWORD lpNumberOfEventsWritten);
    static BOOL DX86_STDCALL WriteConsoleOutputW(HANDLE hConsoleOutput, const CHAR_INFO* lpBuffer, COORD dwBufferSize,
                                                 COORD dwBufferCoord, PSMALL_RECT lpWriteRegion);
    static BOOL DX86_STDCALL WriteConsoleOutputAttribute(HANDLE hConsoleOutput, const WORD* lpAttribute, DWORD nLength,
                                                         COORD dwWriteCoord, LPDWORD lpNumberOfAttrsWritten);
    static BOOL DX86_STDCALL WriteConsoleOutputCharacterW(HANDLE hConsoleOutput, LPCWSTR lpCharacter, DWORD nLength,
                                                          COORD dwWriteCoord, LPDWORD lpNumberOfCharsWritten);

    static BOOL DX86_STDCALL ReadConsoleW(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead,
                                          LPDWORD lpNumberOfCharsRead,
                                          _In_opt_ PCONSOLE_READCONSOLE_CONTROL pInputControl);
    static BOOL DX86_STDCALL ReadConsoleInputW(HANDLE hConsoleInput, PINPUT_RECORD lpBuffer, DWORD nLength,
                                               LPDWORD lpNumberOfEventsRead);
    static BOOL DX86_STDCALL ReadConsoleOutputW(HANDLE hConsoleOutput, PCHAR_INFO lpBuffer, COORD dwBufferSize,
                                                COORD dwBufferCoord, PSMALL_RECT lpReadRegion);
    static BOOL DX86_STDCALL ReadConsoleOutputAttribute(HANDLE hConsoleOutput, LPWORD lpAttribute, DWORD nLength,
                                                        COORD dwReadCoord, LPDWORD lpNumberOfAttrsRead);
    static BOOL DX86_STDCALL ReadConsoleOutputCharacterW(HANDLE hConsoleOutput, LPWSTR lpCharacter, DWORD nLength,
                                                         COORD dwReadCoord, LPDWORD lpNumberOfCharsRead);

    static BOOL DX86_STDCALL SetConsoleActiveScreenBuffer(HANDLE hConsoleOutput);
    static BOOL DX86_STDCALL SetConsoleCP(UINT wCodePageID);
    static BOOL DX86_STDCALL SetConsoleCtrlHandler(PHANDLER_ROUTINE HandlerRoutine, BOOL Add);
    static BOOL DX86_STDCALL SetConsoleCursorInfo(HANDLE hConsoleOutput,
                                                  const CONSOLE_CURSOR_INFO* lpConsoleCursorInfo);
    static BOOL DX86_STDCALL SetConsoleCursorPosition(HANDLE hConsoleOutput, COORD dwCursorPosition);
    static BOOL DX86_STDCALL SetConsoleDisplayMode(HANDLE hConsoleOutput, DWORD dwFlags,
                                                   PCOORD lpNewScreenBufferDimensions);
    static BOOL DX86_STDCALL SetConsoleHistoryInfo(PCONSOLE_HISTORY_INFO lpConsoleHistoryInfo);
    static BOOL DX86_STDCALL SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode);
    static BOOL DX86_STDCALL SetConsoleOutputCP(UINT wCodePageID);
    static BOOL DX86_STDCALL SetConsoleScreenBufferInfoEx(HANDLE hConsoleOutput,
                                                          PCONSOLE_SCREEN_BUFFER_INFOEX lpConsoleScreenBufferInfoEx);
    static BOOL DX86_STDCALL SetConsoleScreenBufferSize(HANDLE hConsoleOutput, COORD dwSize);
    static BOOL DX86_STDCALL SetConsoleTextAttribute(HANDLE hConsoleOutput, WORD wAttributes);
    static BOOL DX86_STDCALL SetConsoleTitleW(LPCWSTR lpConsoleTitle);
    static BOOL DX86_STDCALL SetConsoleWindowInfo(HANDLE hConsoleOutput, BOOL bAbsolute,
                                                  const SMALL_RECT* lpConsoleWindow);

    static DWORD DX86_STDCALL GetConsoleAliasW(LPWSTR lpSource, LPWSTR lpTargetBuffer, DWORD TargetBufferLength,
                                               LPWSTR lpExeName);
    static DWORD DX86_STDCALL GetConsoleAliasesW(LPWSTR lpAliasBuffer, DWORD AliasBufferLength, LPWSTR lpExeName);
    static DWORD DX86_STDCALL GetConsoleAliasesLengthW(LPWSTR lpExeName);
    static DWORD DX86_STDCALL GetConsoleAliasExesW(LPWSTR lpExeNameBuffer, DWORD ExeNameBufferLength);
    static DWORD DX86_STDCALL GetConsoleAliasExesLengthW();
    static UINT DX86_STDCALL GetConsoleCP();
    static BOOL DX86_STDCALL GetConsoleCursorInfo(HANDLE hConsoleOutput, PCONSOLE_CURSOR_INFO lpConsoleCursorInfo);
    static BOOL DX86_STDCALL GetConsoleDisplayMode(LPDWORD lpModeFlags);
    static COORD DX86_STDCALL GetConsoleFontSize(HANDLE hConsoleOutput, DWORD nFont);
    static BOOL DX86_STDCALL GetConsoleHistoryInfo(PCONSOLE_HISTORY_INFO lpConsoleHistoryInfo);
    static BOOL DX86_STDCALL GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode);
    static DWORD DX86_STDCALL GetConsoleOriginalTitleW(LPWSTR lpConsoleTitle, DWORD nSize);
    static UINT DX86_STDCALL GetConsoleOutputCP();
    static DWORD DX86_STDCALL GetConsoleProcessList(LPDWORD lpdwProcessList, DWORD dwProcessCount);
    static BOOL DX86_STDCALL GetConsoleScreenBufferInfo(HANDLE hConsoleOutput,
                                                        PCONSOLE_SCREEN_BUFFER_INFO lpConsoleScreenBufferInfo);
    static BOOL DX86_STDCALL GetConsoleScreenBufferInfoEx(HANDLE hConsoleOutput,
                                                          PCONSOLE_SCREEN_BUFFER_INFOEX lpConsoleScreenBufferInfoEx);
    static BOOL DX86_STDCALL GetConsoleSelectionInfo(PCONSOLE_SELECTION_INFO lpConsoleSelectionInfo);
    static DWORD DX86_STDCALL GetConsoleTitleW(LPWSTR lpConsoleTitle, DWORD nSize);
    static HWND DX86_STDCALL GetConsoleWindow();

public:
    // ---------------------------------------------------------------
    // Test hooks — 时间/Sleep 类 API 的 mock-injection 点. 仅 NDEBUG 未定义
    // (i.e. debug + test 构建) 时生效, Release 走 macro 直接调原 Win32.
    //
    // 用法 (单测里固定"当前时间"):
    //   VOID MyTime(LPFILETIME ft) { ft->dwLowDateTime = ...; }
    //   DScopedHook_GetSystemTimeAsFileTime guard(MyTime);
    //   // 任何 DTime::Now() 内部走 GetSystemTimeAsFileTime 都被替换
    //   work();
    //   // guard 析构自动 restore (= SetHook_*(nullptr))
    //
    // 实现: DWinAPI::GetSystemTimeAsFileTime 内部判 g_hook != null 走 hook,
    // 否则走 ::GetSystemTimeAsFileTime. 单线程切换, 无锁.
    // ---------------------------------------------------------------
    typedef VOID(DX86_STDCALL* hook_GetSystemTimeAsFileTime_t)(LPFILETIME);
    typedef VOID(DX86_STDCALL* hook_GetLocalTime_t)(LPSYSTEMTIME);
    typedef VOID(DX86_STDCALL* hook_Sleep_t)(DWORD);
    typedef BOOL(DX86_STDCALL* hook_QueryPerformanceCounter_t)(LARGE_INTEGER*);
    typedef BOOL(DX86_STDCALL* hook_QueryPerformanceFrequency_t)(LARGE_INTEGER*);
    typedef DWORD(DX86_STDCALL* hook_GetTickCount_t)();
    typedef ULONGLONG(DX86_STDCALL* hook_GetTickCount64_t)();

    // 注册 hook. 传 nullptr 清除 (= restore 原 Win32 API).
    // 推荐用下面 DScopedHook_* 的 RAII 版本, 不要直接 SetHook_*.
    static void SetHook_GetSystemTimeAsFileTime(hook_GetSystemTimeAsFileTime_t hook);
    static void SetHook_GetLocalTime(hook_GetLocalTime_t hook);
    static void SetHook_Sleep(hook_Sleep_t hook);
    static void SetHook_QueryPerformanceCounter(hook_QueryPerformanceCounter_t hook);
    static void SetHook_QueryPerformanceFrequency(hook_QueryPerformanceFrequency_t hook);
    static void SetHook_GetTickCount(hook_GetTickCount_t hook);
    static void SetHook_GetTickCount64(hook_GetTickCount64_t hook);
    // 一次性 clear 所有上面的 hook. 通常单测 teardown 调.
    static void ClearAllHooks();

    D_DISALLOW_ALL_DEFAULT(DWinAPI)
};

// RAII GetSystemTimeAsFileTime mock — 单测固定"当前时间". 见 DWinAPI Test hooks 段.
class DAPI DScopedHook_GetSystemTimeAsFileTime
{
public:
    explicit DScopedHook_GetSystemTimeAsFileTime(DWinAPI::hook_GetSystemTimeAsFileTime_t h)
    {
        DWinAPI::SetHook_GetSystemTimeAsFileTime(h);
    }
    ~DScopedHook_GetSystemTimeAsFileTime()
    {
        DWinAPI::SetHook_GetSystemTimeAsFileTime(nullptr);
    }
    D_DISALLOW_COPY_AND_ASSIGN(DScopedHook_GetSystemTimeAsFileTime)
};

// RAII Sleep mock — 单测里"任意 SleepMs 不真睡". 见 DWinAPI Test hooks 段.
class DAPI DScopedHook_Sleep
{
public:
    explicit DScopedHook_Sleep(DWinAPI::hook_Sleep_t h)
    {
        DWinAPI::SetHook_Sleep(h);
    }
    ~DScopedHook_Sleep()
    {
        DWinAPI::SetHook_Sleep(nullptr);
    }
    D_DISALLOW_COPY_AND_ASSIGN(DScopedHook_Sleep)
};

// RAII QPC mock — 给定固定 tick 序列, 测时间相关的 bench.
class DAPI DScopedHook_QueryPerformanceCounter
{
public:
    explicit DScopedHook_QueryPerformanceCounter(DWinAPI::hook_QueryPerformanceCounter_t h)
    {
        DWinAPI::SetHook_QueryPerformanceCounter(h);
    }
    ~DScopedHook_QueryPerformanceCounter()
    {
        DWinAPI::SetHook_QueryPerformanceCounter(nullptr);
    }
    D_DISALLOW_COPY_AND_ASSIGN(DScopedHook_QueryPerformanceCounter)
};

#if defined(NDEBUG)
#define DWinAPI_GetLastError ::GetLastError
#define DWinAPI_SetLastError ::SetLastError
#define DWinAPI_WSAGetLastError ::WSAGetLastError
#define DWinAPI_FormatMessageW ::FormatMessageW

#define DWinAPI_MultiByteToWideChar MultiByteToWideChar
#define DWinAPI_WideCharToMultiByte WideCharToMultiByte
#define DWinAPI_IsTextUnicode IsTextUnicode

#define DWinAPI_SetHandleInformation SetHandleInformation
#define DWinAPI_CreatePipe CreatePipe
#define DWinAPI_GetHandleInformation GetHandleInformation
#define DWinAPI_DuplicateHandle DuplicateHandle

#define DWinAPI_CreateBoundaryDescriptorW CreateBoundaryDescriptorW
#define DWinAPI_DeleteBoundaryDescriptor DeleteBoundaryDescriptor
#define DWinAPI_AddSIDToBoundaryDescriptor AddSIDToBoundaryDescriptor

#define DWinAPI_CreatePrivateNamespaceW CreatePrivateNamespaceW
#define DWinAPI_ClosePrivateNamespace ClosePrivateNamespace
#define DWinAPI_ConvertStringSecurityDescriptorToSecurityDescriptorW \
    ConvertStringSecurityDescriptorToSecurityDescriptorW

#define DWinAPI_GetStartupInfoW GetStartupInfoW
#define DWinAPI_GetCommandLineW GetCommandLineW
#define DWinAPI_CommandLineToArgvW CommandLineToArgvW

#define DWinAPI_GetEnvironmentStringsW GetEnvironmentStringsW
#define DWinAPI_FreeEnvironmentStringsW FreeEnvironmentStringsW
#define DWinAPI_GetEnvironmentVariableW GetEnvironmentVariableW
#define DWinAPI_ExpandEnvironmentStringsW ExpandEnvironmentStringsW
#define DWinAPI_SetEnvironmentVariableW SetEnvironmentVariableW

#define DWinAPI_SetErrorMode SetErrorMode
#define DWinAPI_SetThreadErrorMode ::SetThreadErrorMode
#define DWinAPI_GetDriveTypeW GetDriveTypeW
#define DWinAPI_GetLogicalDrives GetLogicalDrives
#define DWinAPI_GetDiskFreeSpaceExW GetDiskFreeSpaceExW
#define DWinAPI_GetVolumeInformationW GetVolumeInformationW
#define DWinAPI_GetVolumePathNameW GetVolumePathNameW
#define DWinAPI_GetSystemWindowsDirectoryW GetSystemWindowsDirectoryW

#define DWinAPI_GetCurrentDirectoryW GetCurrentDirectoryW
#define DWinAPI_SetCurrentDirectoryW SetCurrentDirectoryW

#define DWinAPI_GetFullPathNameW GetFullPathNameW
#define DWinAPI_VerifyVersionInfoW VerifyVersionInfoW

#define DWinAPI_CreateProcessW CreateProcessW
#define DWinAPI_InitializeProcThreadAttributeList InitializeProcThreadAttributeList
#define DWinAPI_UpdateProcThreadAttribute UpdateProcThreadAttribute
#define DWinAPI_DeleteProcThreadAttributeList DeleteProcThreadAttributeList
#define DWinAPI_ExitProcess ExitProcess
#define DWinAPI_TerminateProcess TerminateProcess
#define DWinAPI_GetExitCodeProcess GetExitCodeProcess

#define DWinAPI_OpenProcessToken OpenProcessToken
#define DWinAPI_GetTokenInformation GetTokenInformation
#define DWinAPI_CreateWellKnownSid CreateWellKnownSid
#define DWinAPI_CheckTokenMembership CheckTokenMembership
#define DWinAPI_GetCurrentProcess GetCurrentProcess
#define DWinAPI_GetCurrentProcessId GetCurrentProcessId
#define DWinAPI_ProcessIdToSessionId ProcessIdToSessionId
#define DWinAPI_OpenProcess OpenProcess
#define DWinAPI_GetProcessTimes GetProcessTimes
#define DWinAPI_GetProcessIoCounters GetProcessIoCounters
#define DWinAPI_QueryFullProcessImageNameW QueryFullProcessImageNameW

//#define DWinAPI_K32GetModuleFileNameExW K32GetModuleFileNameExW
//#define DWinAPI_K32GetProcessImageFileNameW K32GetProcessImageFileNameW
//#define DWinAPI_K32EnumProcesses K32EnumProcesses
//#define DWinAPI_K32GetProcessMemoryInfo K32GetProcessMemoryInfo

#define DWinAPI_ShellExecuteExW ShellExecuteExW
#define DWinAPI_IsUserAnAdmin IsUserAnAdmin

#define DWinAPI_IsProcessInJob IsProcessInJob
#define DWinAPI_CreateJobObjectW CreateJobObjectW
#define DWinAPI_SetInformationJobObject SetInformationJobObject
#define DWinAPI_AssignProcessToJobObject AssignProcessToJobObject
#define DWinAPI_OpenJobObjectW OpenJobObjectW
#define DWinAPI_UserHandleGrantAccess UserHandleGrantAccess
#define DWinAPI_QueryInformationJobObject QueryInformationJobObject
#define DWinAPI_TerminateJobObject TerminateJobObject

#define DWinAPI_CreateThread CreateThread
#define DWinAPI_ExitThread ExitThread
#define DWinAPI_TerminateThread TerminateThread
#define DWinAPI_GetExitCodeThread GetExitCodeThread
#define DWinAPI_GetCurrentThread GetCurrentThread
#define DWinAPI_GetCurrentThreadId GetCurrentThreadId
#define DWinAPI_GetThreadTimes GetThreadTimes
#define DWinAPI_GetSystemTimeAdjustment GetSystemTimeAdjustment
#define DWinAPI_GetSystemTimeAsFileTime GetSystemTimeAsFileTime
#define DWinAPI_GetLocalTime GetLocalTime
#define DWinAPI_QueryPerformanceCounter QueryPerformanceCounter
#define DWinAPI_QueryPerformanceFrequency QueryPerformanceFrequency
#define DWinAPI_GetTickCount GetTickCount
#define DWinAPI_GetTickCount64 GetTickCount64
#define DWinAPI_DebugBreak DebugBreak
#define DWinAPI_errno_ptr DWinAPI::errno_ptr
#define DWinAPI_SuspendThread SuspendThread
#define DWinAPI_ResumeThread ResumeThread
#define DWinAPI_GetThreadContext GetThreadContext
#define DWinAPI_RtlCaptureContext ::RtlCaptureContext
#define DWinAPI_Sleep Sleep
#define DWinAPI_SwitchToThread SwitchToThread

#define DWinAPI_InitializeCriticalSection InitializeCriticalSection
#define DWinAPI_DeleteCriticalSection DeleteCriticalSection
#define DWinAPI_EnterCriticalSection EnterCriticalSection
#define DWinAPI_LeaveCriticalSection LeaveCriticalSection
#define DWinAPI_InitializeCriticalSectionAndSpinCount InitializeCriticalSectionAndSpinCount
#define DWinAPI_SetCriticalSectionSpinCount SetCriticalSectionSpinCount
#define DWinAPI_TryEnterCriticalSection TryEnterCriticalSection

#define DWinAPI_InitializeSRWLock InitializeSRWLock
#define DWinAPI_AcquireSRWLockExclusive AcquireSRWLockExclusive
#define DWinAPI_TryAcquireSRWLockExclusive ::TryAcquireSRWLockExclusive
#define DWinAPI_ReleaseSRWLockExclusive ReleaseSRWLockExclusive
#define DWinAPI_AcquireSRWLockShared AcquireSRWLockShared
#define DWinAPI_TryAcquireSRWLockShared ::TryAcquireSRWLockShared
#define DWinAPI_ReleaseSRWLockShared ReleaseSRWLockShared

#define DWinAPI_InitializeConditionVariable InitializeConditionVariable
#define DWinAPI_SleepConditionVariableCS SleepConditionVariableCS
#define DWinAPI_SleepConditionVariableSRW SleepConditionVariableSRW
#define DWinAPI_WakeConditionVariable WakeConditionVariable
#define DWinAPI_WakeAllConditionVariable WakeAllConditionVariable

#define DWinAPI_CreateEventW CreateEventW
#define DWinAPI_CreateEventExW CreateEventExW
#define DWinAPI_OpenEventW OpenEventW
#define DWinAPI_SetEvent SetEvent
#define DWinAPI_ResetEvent ResetEvent
#define DWinAPI_PulseEvent PulseEvent

#define DWinAPI_CreateWaitableTimerW CreateWaitableTimerW
#define DWinAPI_CreateWaitableTimerExW CreateWaitableTimerExW
#define DWinAPI_SetWaitableTimer SetWaitableTimer
#define DWinAPI_CancelWaitableTimer CancelWaitableTimer
#define DWinAPI_WaitForSingleObject WaitForSingleObject
#define DWinAPI_WaitForMultipleObjects WaitForMultipleObjects

#define DWinAPI_CreateSemaphoreW CreateSemaphoreW
#define DWinAPI_CreateSemaphoreExW CreateSemaphoreExW
#define DWinAPI_OpenSemaphoreW OpenSemaphoreW
#define DWinAPI_ReleaseSemaphore ReleaseSemaphore

#define DWinAPI_CreateMutexW CreateMutexW
#define DWinAPI_CreateMutexExW CreateMutexExW
#define DWinAPI_OpenMutexW OpenMutexW
#define DWinAPI_ReleaseMutex ReleaseMutex

#define DWinAPI_WaitForInputIdle WaitForInputIdle
#define DWinAPI_MsgWaitForMultipleObjects MsgWaitForMultipleObjects
#define DWinAPI_MsgWaitForMultipleObjectsEx MsgWaitForMultipleObjectsEx
#define DWinAPI_WaitForDebugEvent WaitForDebugEvent
#define DWinAPI_SignalObjectAndWait SignalObjectAndWait

#define DWinAPI_SetCommConfig SetCommConfig
#define DWinAPI_SetMailslotInfo SetMailslotInfo
#define DWinAPI_GetFileType GetFileType
#define DWinAPI_GetCompressedFileSizeW GetCompressedFileSizeW

#define DWinAPI_CreateFileW CreateFileW
#define DWinAPI_CreateFileA CreateFileA
#define DWinAPI_FlushViewOfFile FlushViewOfFile
#define DWinAPI_DeleteFileA DeleteFileA
#define DWinAPI_DeleteFileW DeleteFileW
#define DWinAPI_MoveFileA MoveFileA
#define DWinAPI_MoveFileW MoveFileW
#define DWinAPI_MoveFileExW MoveFileExW
#define DWinAPI_FileTimeToLocalFileTime FileTimeToLocalFileTime
#define DWinAPI_FileTimeToSystemTime FileTimeToSystemTime
#define DWinAPI_SystemTimeToFileTime SystemTimeToFileTime
#define DWinAPI_SystemTimeToTzSpecificLocalTime ::SystemTimeToTzSpecificLocalTime
#define DWinAPI_TzSpecificLocalTimeToSystemTime ::TzSpecificLocalTimeToSystemTime
#define DWinAPI_ReadFile ReadFile
#define DWinAPI_WriteFile WriteFile
#define DWinAPI_GetFileSizeEx GetFileSizeEx
#define DWinAPI_SetFilePointerEx SetFilePointerEx
#define DWinAPI_SetEndOfFile ::SetEndOfFile
#define DWinAPI_FlushFileBuffers FlushFileBuffers
#define DWinAPI_DeviceIoControl DeviceIoControl
#define DWinAPI_CloseHandle CloseHandle
#define DWinAPI_GetStdHandle GetStdHandle
#define DWinAPI_CancelSynchronousIo CancelSynchronousIo

#define DWinAPI_WaitForMultipleObjectsEx WaitForMultipleObjectsEx
#define DWinAPI_CancelIo CancelIo
#define DWinAPI_CancelIoEx CancelIoEx
#define DWinAPI_SetFileCompletionNotificationModes SetFileCompletionNotificationModes
#define DWinAPI_GetOverlappedResult GetOverlappedResult
#define DWinAPI_ReadFileEx ReadFileEx
#define DWinAPI_WriteFileEx WriteFileEx
#define DWinAPI_QueueUserAPC QueueUserAPC

#define DWinAPI_TrySubmitThreadpoolCallback TrySubmitThreadpoolCallback

#define DWinAPI_CreateThreadpoolWork CreateThreadpoolWork
#define DWinAPI_SubmitThreadpoolWork SubmitThreadpoolWork
#define DWinAPI_WaitForThreadpoolWorkCallbacks WaitForThreadpoolWorkCallbacks
#define DWinAPI_CloseThreadpoolWork CloseThreadpoolWork

#define DWinAPI_CreateThreadpoolTimer CreateThreadpoolTimer
#define DWinAPI_SetThreadpoolTimer SetThreadpoolTimer
#define DWinAPI_IsThreadpoolTimerSet IsThreadpoolTimerSet
#define DWinAPI_WaitForThreadpoolTimerCallbacks WaitForThreadpoolTimerCallbacks
#define DWinAPI_CloseThreadpoolTimer CloseThreadpoolTimer

#define DWinAPI_CreateThreadpoolWait CreateThreadpoolWait
#define DWinAPI_SetThreadpoolWait SetThreadpoolWait
#define DWinAPI_WaitForThreadpoolWaitCallbacks WaitForThreadpoolWaitCallbacks
#define DWinAPI_CloseThreadpoolWait CloseThreadpoolWait

#define DWinAPI_CreateThreadpoolIo CreateThreadpoolIo
#define DWinAPI_StartThreadpoolIo StartThreadpoolIo
#define DWinAPI_CancelThreadpoolIo CancelThreadpoolIo
#define DWinAPI_CloseThreadpoolIo CloseThreadpoolIo
#define DWinAPI_WaitForThreadpoolIoCallbacks WaitForThreadpoolIoCallbacks

#define DWinAPI_LeaveCriticalSectionWhenCallbackReturns LeaveCriticalSectionWhenCallbackReturns
#define DWinAPI_ReleaseMutexWhenCallbackReturns ReleaseMutexWhenCallbackReturns
#define DWinAPI_ReleaseSemaphoreWhenCallbackReturns ReleaseSemaphoreWhenCallbackReturns
#define DWinAPI_SetEventWhenCallbackReturns SetEventWhenCallbackReturns
#define DWinAPI_FreeLibraryWhenCallbackReturns FreeLibraryWhenCallbackReturns
#define DWinAPI_CallbackMayRunLong CallbackMayRunLong
#define DWinAPI_DisassociateCurrentThreadFromCallback DisassociateCurrentThreadFromCallback

#define DWinAPI_CreateThreadpool CreateThreadpool
#define DWinAPI_SetThreadpoolThreadMinimum SetThreadpoolThreadMinimum
#define DWinAPI_SetThreadpoolThreadMaximum SetThreadpoolThreadMaximum
#define DWinAPI_CloseThreadpool CloseThreadpool
#define DWinAPI_InitializeThreadpoolEnvironment InitializeThreadpoolEnvironment
#define DWinAPI_DestroyThreadpoolEnvironment DestroyThreadpoolEnvironment
#define DWinAPI_SetThreadpoolCallbackPool SetThreadpoolCallbackPool
#define DWinAPI_SetThreadpoolCallbackRunsLong SetThreadpoolCallbackRunsLong
#define DWinAPI_SetThreadpoolCallbackLibrary SetThreadpoolCallbackLibrary

#define DWinAPI_CreateThreadpoolCleanupGroup CreateThreadpoolCleanupGroup
#define DWinAPI_SetThreadpoolCallbackCleanupGroup SetThreadpoolCallbackCleanupGroup
#define DWinAPI_CleanupGroupCancelCallback DWinAPI::CleanupGroupCancelCallback
#define DWinAPI_CloseThreadpoolCleanupGroupMembers CloseThreadpoolCleanupGroupMembers
#define DWinAPI_CloseThreadpoolCleanupGroup CloseThreadpoolCleanupGroup

#define DWinAPI_ConvertThreadToFiber ConvertThreadToFiber
#define DWinAPI_ConvertThreadToFiberEx ConvertThreadToFiberEx
#define DWinAPI_CreateFiber CreateFiber
#define DWinAPI_CreateFiberEx CreateFiberEx
#define DWinAPI_SwitchToFiber SwitchToFiber
#define DWinAPI_DeleteFiber DeleteFiber
#define DWinAPI_FlsAlloc FlsAlloc
#define DWinAPI_FlsFree FlsFree
#define DWinAPI_FlsGetValue FlsGetValue
#define DWinAPI_FlsSetValue FlsSetValue
#define DWinAPI_IsThreadAFiber IsThreadAFiber
#define DWinAPI_GetCurrentFiber GetCurrentFiber
#define DWinAPI_GetFiberData GetFiberData

#define DWinAPI_GetCurrentProcessorNumber GetCurrentProcessorNumber
#define DWinAPI_GetSystemInfo GetSystemInfo
#define DWinAPI_GetLogicalProcessorInformation GetLogicalProcessorInformation
#define DWinAPI_IsWow64Process IsWow64Process
#define DWinAPI_GetNativeSystemInfo GetNativeSystemInfo
#define DWinAPI_GlobalMemoryStatusEx GlobalMemoryStatusEx
#define DWinAPI_GetNumaProcessorNode GetNumaProcessorNode
#define DWinAPI_GetNumaHighestNodeNumber GetNumaHighestNodeNumber
#define DWinAPI_GetNumaNodeProcessorMask GetNumaNodeProcessorMask

#define DWinAPI_VirtualQuery VirtualQuery
#define DWinAPI_VirtualQueryEx VirtualQueryEx
#define DWinAPI_VirtualAlloc VirtualAlloc
#define DWinAPI_VirtualAllocEx VirtualAllocEx
#define DWinAPI_VirtualAllocExNuma VirtualAllocExNuma
#define DWinAPI_GetLargePageMinimum GetLargePageMinimum
#define DWinAPI_VirtualFree VirtualFree
#define DWinAPI_VirtualFreeEx VirtualFreeEx
#define DWinAPI_VirtualProtect VirtualProtect
#define DWinAPI_VirtualProtectEx VirtualProtectEx
#define DWinAPI_VirtualLock VirtualLock
#define DWinAPI_VirtualUnlock VirtualUnlock
#define DWinAPI_AllocateUserPhysicalPages AllocateUserPhysicalPages
#define DWinAPI_MapUserPhysicalPages MapUserPhysicalPages
#define DWinAPI_FreeUserPhysicalPages FreeUserPhysicalPages

#define DWinAPI_CreateFileMappingW CreateFileMappingW
#define DWinAPI_MapViewOfFile MapViewOfFile
#define DWinAPI_MapViewOfFileEx MapViewOfFileEx
#define DWinAPI_UnmapViewOfFile UnmapViewOfFile

#define DWinAPI_GetProcessHeap GetProcessHeap
#define DWinAPI_HeapCreate HeapCreate
#define DWinAPI_HeapAlloc HeapAlloc
#define DWinAPI_HeapReAlloc HeapReAlloc
#define DWinAPI_HeapSize HeapSize
#define DWinAPI_HeapFree HeapFree
#define DWinAPI_HeapDestroy HeapDestroy
#define DWinAPI_HeapSetInformation HeapSetInformation
#define DWinAPI_HeapQueryInformation HeapQueryInformation

#define DWinAPI_Heap32First Heap32First
#define DWinAPI_Heap32Next Heap32Next
#define DWinAPI_Heap32ListFirst Heap32ListFirst
#define DWinAPI_Heap32ListNext Heap32ListNext
#define DWinAPI_GetProcessHeaps GetProcessHeaps
#define DWinAPI_HeapValidate HeapValidate
#define DWinAPI_HeapCompact HeapCompact
#define DWinAPI_HeapLock HeapLock
#define DWinAPI_HeapUnlock HeapUnlock
#define DWinAPI_HeapWalk HeapWalk

#define DWinAPI_LocalAlloc LocalAlloc
#define DWinAPI_LocalFlags LocalFlags
#define DWinAPI_LocalSize LocalSize
#define DWinAPI_LocalReAlloc LocalReAlloc
#define DWinAPI_LocalLock LocalLock
#define DWinAPI_LocalUnlock LocalUnlock
#define DWinAPI_LocalFree LocalFree

#define DWinAPI_GlobalAlloc GlobalAlloc
#define DWinAPI_GlobalFlags GlobalFlags
#define DWinAPI_GlobalSize GlobalSize
#define DWinAPI_GlobalReAlloc GlobalReAlloc
#define DWinAPI_GlobalLock GlobalLock
#define DWinAPI_GlobalUnlock GlobalUnlock
#define DWinAPI_GlobalFree GlobalFree

#define DWinAPI_LoadLibraryW LoadLibraryW
#define DWinAPI_LoadLibraryExW LoadLibraryExW
#define DWinAPI_FreeLibrary FreeLibrary
#define DWinAPI_FreeLibraryAndExitThread FreeLibraryAndExitThread
// vsnwprintf_s / vscwprintf 旧码经 DAPI 包 UCRT, 现已改 Dream native;
// DStdLib::vswprintf / DString::Format 直接走 DStrFmt narrow + ASCII↔UTF-16.
#define DWinAPI_GetModuleHandleW GetModuleHandleW
#define DWinAPI_GetModuleHandleExW GetModuleHandleExW
#define DWinAPI_GetModuleFileNameW GetModuleFileNameW
#define DWinAPI_GetSystemDirectoryW GetSystemDirectoryW
#define DWinAPI_GetTempPathA GetTempPathA
#define DWinAPI_GetTempPathW GetTempPathW
#define DWinAPI_GetWindowsDirectoryW GetWindowsDirectoryW
#define DWinAPI_GetShortPathNameW GetShortPathNameW
#define DWinAPI_SHGetSpecialFolderLocation SHGetSpecialFolderLocation
#define DWinAPI_SHGetPathFromIDListW SHGetPathFromIDListW
#define DWinAPI_GetProcAddress GetProcAddress
#define DWinAPI_DisableThreadLibraryCalls DisableThreadLibraryCalls

#define DWinAPI_TlsAlloc TlsAlloc
#define DWinAPI_TlsSetValue TlsSetValue
#define DWinAPI_TlsGetValue TlsGetValue
#define DWinAPI_TlsFree TlsFree

#define DWinAPI_SetWindowsHookExW SetWindowsHookExW
#define DWinAPI_UnhookWindowsHookEx UnhookWindowsHookEx
#define DWinAPI_CreateRemoteThread CreateRemoteThread
#define DWinAPI_ReadProcessMemory ReadProcessMemory
#define DWinAPI_WriteProcessMemory WriteProcessMemory

#define DWinAPI_WriteConsoleW WriteConsoleW
#define DWinAPI_WriteConsoleInputW WriteConsoleInputW
#define DWinAPI_WriteConsoleOutputW WriteConsoleOutputW
#define DWinAPI_WriteConsoleOutputAttribute WriteConsoleOutputAttribute
#define DWinAPI_WriteConsoleOutputCharacterW WriteConsoleOutputCharacterW

#define DWinAPI_ReadConsoleW ReadConsoleW
#define DWinAPI_ReadConsoleInputW ReadConsoleInputW
#define DWinAPI_ReadConsoleOutputW ReadConsoleOutputW
#define DWinAPI_ReadConsoleOutputAttribute ReadConsoleOutputAttribute
#define DWinAPI_ReadConsoleOutputCharacterW ReadConsoleOutputCharacterW

#define DWinAPI_SetConsoleActiveScreenBuffer SetConsoleActiveScreenBuffer
#define DWinAPI_SetConsoleCP SetConsoleCP
#define DWinAPI_SetConsoleCtrlHandler SetConsoleCtrlHandler
#define DWinAPI_SetConsoleCursorInfo SetConsoleCursorInfo
#define DWinAPI_SetConsoleCursorPosition SetConsoleCursorPosition
#define DWinAPI_SetConsoleDisplayMode SetConsoleDisplayMode
#define DWinAPI_SetConsoleHistoryInfo SetConsoleHistoryInfo
#define DWinAPI_SetConsoleMode SetConsoleMode
#define DWinAPI_SetConsoleOutputCP SetConsoleOutputCP
#define DWinAPI_SetConsoleScreenBufferInfoEx SetConsoleScreenBufferInfoEx
#define DWinAPI_SetConsoleScreenBufferSize SetConsoleScreenBufferSize
#define DWinAPI_SetConsoleTextAttribute SetConsoleTextAttribute
#define DWinAPI_SetConsoleTitleW SetConsoleTitleW
#define DWinAPI_SetConsoleWindowInfo SetConsoleWindowInfo

#define DWinAPI_GetConsoleAliasW GetConsoleAliasW
#define DWinAPI_GetConsoleAliasesW GetConsoleAliasesW
#define DWinAPI_GetConsoleAliasesLengthW GetConsoleAliasesLengthW
#define DWinAPI_GetConsoleAliasExesW GetConsoleAliasExesW
#define DWinAPI_GetConsoleAliasExesLengthW GetConsoleAliasExesLengthW
#define DWinAPI_GetConsoleCP GetConsoleCP
#define DWinAPI_GetConsoleCursorInfo GetConsoleCursorInfo
#define DWinAPI_GetConsoleDisplayMode GetConsoleDisplayMode
#define DWinAPI_GetConsoleFontSize GetConsoleFontSize
#define DWinAPI_GetConsoleHistoryInfo GetConsoleHistoryInfo
#define DWinAPI_GetConsoleMode GetConsoleMode
#define DWinAPI_GetConsoleOriginalTitleW GetConsoleOriginalTitleW
#define DWinAPI_GetConsoleOutputCP GetConsoleOutputCP
#define DWinAPI_GetConsoleProcessList GetConsoleProcessList
#define DWinAPI_GetConsoleScreenBufferInfo GetConsoleScreenBufferInfo
#define DWinAPI_GetConsoleScreenBufferInfoEx GetConsoleScreenBufferInfoEx
#define DWinAPI_GetConsoleSelectionInfo GetConsoleSelectionInfo
#define DWinAPI_GetConsoleTitleW GetConsoleTitleW
#define DWinAPI_GetConsoleWindow GetConsoleWindow

#else

#define DWinAPI_GetLastError DWinAPI::GetLastError
#define DWinAPI_SetLastError DWinAPI::SetLastError
#define DWinAPI_WSAGetLastError DWinAPI::WSAGetLastError
#define DWinAPI_FormatMessageW DWinAPI::FormatMessageW

#define DWinAPI_MultiByteToWideChar DWinAPI::MultiByteToWideChar
#define DWinAPI_WideCharToMultiByte DWinAPI::WideCharToMultiByte
#define DWinAPI_IsTextUnicode DWinAPI::IsTextUnicode

#define DWinAPI_SetHandleInformation DWinAPI::SetHandleInformation
#define DWinAPI_CreatePipe DWinAPI::CreatePipe
#define DWinAPI_GetHandleInformation DWinAPI::GetHandleInformation
#define DWinAPI_DuplicateHandle DWinAPI::DuplicateHandle

#define DWinAPI_CreateBoundaryDescriptorW DWinAPI::CreateBoundaryDescriptorW
#define DWinAPI_DeleteBoundaryDescriptor DWinAPI::DeleteBoundaryDescriptor
#define DWinAPI_AddSIDToBoundaryDescriptor DWinAPI::AddSIDToBoundaryDescriptor

#define DWinAPI_CreatePrivateNamespaceW DWinAPI::CreatePrivateNamespaceW
#define DWinAPI_ClosePrivateNamespace DWinAPI::ClosePrivateNamespace
#define DWinAPI_ConvertStringSecurityDescriptorToSecurityDescriptorW \
    DWinAPI::ConvertStringSecurityDescriptorToSecurityDescriptorW

#define DWinAPI_GetStartupInfoW DWinAPI::GetStartupInfoW
#define DWinAPI_GetCommandLineW DWinAPI::GetCommandLineW
#define DWinAPI_CommandLineToArgvW DWinAPI::CommandLineToArgvW

#define DWinAPI_GetEnvironmentStringsW DWinAPI::GetEnvironmentStringsW
#define DWinAPI_FreeEnvironmentStringsW DWinAPI::FreeEnvironmentStringsW
#define DWinAPI_GetEnvironmentVariableW DWinAPI::GetEnvironmentVariableW
#define DWinAPI_ExpandEnvironmentStringsW DWinAPI::ExpandEnvironmentStringsW
#define DWinAPI_SetEnvironmentVariableW DWinAPI::SetEnvironmentVariableW

#define DWinAPI_SetErrorMode DWinAPI::SetErrorMode
#define DWinAPI_SetThreadErrorMode DWinAPI::SetThreadErrorMode
#define DWinAPI_GetDriveTypeW DWinAPI::GetDriveTypeW
#define DWinAPI_GetLogicalDrives DWinAPI::GetLogicalDrives
#define DWinAPI_GetDiskFreeSpaceExW DWinAPI::GetDiskFreeSpaceExW
#define DWinAPI_GetVolumeInformationW DWinAPI::GetVolumeInformationW
#define DWinAPI_GetVolumePathNameW DWinAPI::GetVolumePathNameW
#define DWinAPI_GetSystemWindowsDirectoryW DWinAPI::GetSystemWindowsDirectoryW

#define DWinAPI_GetCurrentDirectoryW DWinAPI::GetCurrentDirectoryW
#define DWinAPI_SetCurrentDirectoryW DWinAPI::SetCurrentDirectoryW

#define DWinAPI_GetFullPathNameW DWinAPI::GetFullPathNameW
#define DWinAPI_VerifyVersionInfoW DWinAPI::VerifyVersionInfoW

#define DWinAPI_CreateProcessW DWinAPI::CreateProcessW
#define DWinAPI_InitializeProcThreadAttributeList DWinAPI::InitializeProcThreadAttributeList
#define DWinAPI_UpdateProcThreadAttribute DWinAPI::UpdateProcThreadAttribute
#define DWinAPI_DeleteProcThreadAttributeList DWinAPI::DeleteProcThreadAttributeList
#define DWinAPI_ExitProcess DWinAPI::ExitProcess
#define DWinAPI_TerminateProcess DWinAPI::TerminateProcess
#define DWinAPI_GetExitCodeProcess DWinAPI::GetExitCodeProcess

#define DWinAPI_OpenProcessToken DWinAPI::OpenProcessToken
#define DWinAPI_GetTokenInformation DWinAPI::GetTokenInformation
#define DWinAPI_CreateWellKnownSid DWinAPI::CreateWellKnownSid
#define DWinAPI_CheckTokenMembership DWinAPI::CheckTokenMembership
#define DWinAPI_GetCurrentProcess DWinAPI::GetCurrentProcess
#define DWinAPI_GetCurrentProcessId DWinAPI::GetCurrentProcessId
#define DWinAPI_ProcessIdToSessionId DWinAPI::ProcessIdToSessionId
#define DWinAPI_OpenProcess DWinAPI::OpenProcess
#define DWinAPI_GetProcessTimes DWinAPI::GetProcessTimes
#define DWinAPI_GetProcessIoCounters DWinAPI::GetProcessIoCounters
#define DWinAPI_QueryFullProcessImageNameW DWinAPI::QueryFullProcessImageNameW

//#define DWinAPI_K32GetModuleFileNameExW DWinAPI::K32GetModuleFileNameExW
//#define DWinAPI_K32GetProcessImageFileNameW DWinAPI::K32GetProcessImageFileNameW
//#define DWinAPI_K32EnumProcesses DWinAPI::K32EnumProcesses
//#define DWinAPI_K32GetProcessMemoryInfo DWinAPI::K32GetProcessMemoryInfo

#define DWinAPI_ShellExecuteExW DWinAPI::ShellExecuteExW
#define DWinAPI_IsUserAnAdmin DWinAPI::IsUserAnAdmin

#define DWinAPI_IsProcessInJob DWinAPI::IsProcessInJob
#define DWinAPI_CreateJobObjectW DWinAPI::CreateJobObjectW
#define DWinAPI_SetInformationJobObject DWinAPI::SetInformationJobObject
#define DWinAPI_AssignProcessToJobObject DWinAPI::AssignProcessToJobObject
#define DWinAPI_OpenJobObjectW DWinAPI::OpenJobObjectW
#define DWinAPI_UserHandleGrantAccess DWinAPI::UserHandleGrantAccess
#define DWinAPI_QueryInformationJobObject DWinAPI::QueryInformationJobObject
#define DWinAPI_TerminateJobObject DWinAPI::TerminateJobObject

#define DWinAPI_CreateThread DWinAPI::CreateThread
#define DWinAPI_ExitThread DWinAPI::ExitThread
#define DWinAPI_TerminateThread DWinAPI::TerminateThread
#define DWinAPI_GetExitCodeThread DWinAPI::GetExitCodeThread
#define DWinAPI_GetCurrentThread DWinAPI::GetCurrentThread
#define DWinAPI_GetCurrentThreadId DWinAPI::GetCurrentThreadId
#define DWinAPI_GetThreadTimes DWinAPI::GetThreadTimes
#define DWinAPI_GetSystemTimeAdjustment DWinAPI::GetSystemTimeAdjustment
#define DWinAPI_GetSystemTimeAsFileTime DWinAPI::GetSystemTimeAsFileTime
#define DWinAPI_GetLocalTime DWinAPI::GetLocalTime
#define DWinAPI_QueryPerformanceCounter DWinAPI::QueryPerformanceCounter
#define DWinAPI_QueryPerformanceFrequency DWinAPI::QueryPerformanceFrequency
#define DWinAPI_GetTickCount DWinAPI::GetTickCount
#define DWinAPI_GetTickCount64 DWinAPI::GetTickCount64
#define DWinAPI_DebugBreak DWinAPI::DebugBreak
#define DWinAPI_errno_ptr DWinAPI::errno_ptr
#define DWinAPI_SuspendThread DWinAPI::SuspendThread
#define DWinAPI_ResumeThread DWinAPI::ResumeThread
#define DWinAPI_GetThreadContext DWinAPI::GetThreadContext
#define DWinAPI_RtlCaptureContext DWinAPI::RtlCaptureContext
#define DWinAPI_Sleep DWinAPI::Sleep
#define DWinAPI_SwitchToThread DWinAPI::SwitchToThread

#define DWinAPI_InitializeCriticalSection DWinAPI::InitializeCriticalSection
#define DWinAPI_DeleteCriticalSection DWinAPI::DeleteCriticalSection
#define DWinAPI_EnterCriticalSection DWinAPI::EnterCriticalSection
#define DWinAPI_LeaveCriticalSection DWinAPI::LeaveCriticalSection
#define DWinAPI_InitializeCriticalSectionAndSpinCount DWinAPI::InitializeCriticalSectionAndSpinCount
#define DWinAPI_SetCriticalSectionSpinCount DWinAPI::SetCriticalSectionSpinCount
#define DWinAPI_TryEnterCriticalSection DWinAPI::TryEnterCriticalSection

#define DWinAPI_InitializeSRWLock DWinAPI::InitializeSRWLock
#define DWinAPI_AcquireSRWLockExclusive DWinAPI::AcquireSRWLockExclusive
#define DWinAPI_TryAcquireSRWLockExclusive DWinAPI::TryAcquireSRWLockExclusive
#define DWinAPI_ReleaseSRWLockExclusive DWinAPI::ReleaseSRWLockExclusive
#define DWinAPI_AcquireSRWLockShared DWinAPI::AcquireSRWLockShared
#define DWinAPI_TryAcquireSRWLockShared DWinAPI::TryAcquireSRWLockShared
#define DWinAPI_ReleaseSRWLockShared DWinAPI::ReleaseSRWLockShared

#define DWinAPI_InitializeConditionVariable DWinAPI::InitializeConditionVariable
#define DWinAPI_SleepConditionVariableCS DWinAPI::SleepConditionVariableCS
#define DWinAPI_SleepConditionVariableSRW DWinAPI::SleepConditionVariableSRW
#define DWinAPI_WakeConditionVariable DWinAPI::WakeConditionVariable
#define DWinAPI_WakeAllConditionVariable DWinAPI::WakeAllConditionVariable

#define DWinAPI_CreateEventW DWinAPI::CreateEventW
#define DWinAPI_CreateEventExW DWinAPI::CreateEventExW
#define DWinAPI_OpenEventW DWinAPI::OpenEventW
#define DWinAPI_SetEvent DWinAPI::SetEvent
#define DWinAPI_ResetEvent DWinAPI::ResetEvent
#define DWinAPI_PulseEvent DWinAPI::PulseEvent

#define DWinAPI_CreateWaitableTimerW DWinAPI::CreateWaitableTimerW
#define DWinAPI_CreateWaitableTimerExW DWinAPI::CreateWaitableTimerExW
#define DWinAPI_SetWaitableTimer DWinAPI::SetWaitableTimer
#define DWinAPI_CancelWaitableTimer DWinAPI::CancelWaitableTimer
#define DWinAPI_WaitForSingleObject DWinAPI::WaitForSingleObject
#define DWinAPI_WaitForMultipleObjects DWinAPI::WaitForMultipleObjects

#define DWinAPI_CreateSemaphoreW DWinAPI::CreateSemaphoreW
#define DWinAPI_CreateSemaphoreExW DWinAPI::CreateSemaphoreExW
#define DWinAPI_OpenSemaphoreW DWinAPI::OpenSemaphoreW
#define DWinAPI_ReleaseSemaphore DWinAPI::ReleaseSemaphore

#define DWinAPI_CreateMutexW DWinAPI::CreateMutexW
#define DWinAPI_CreateMutexExW DWinAPI::CreateMutexExW
#define DWinAPI_OpenMutexW DWinAPI::OpenMutexW
#define DWinAPI_ReleaseMutex DWinAPI::ReleaseMutex

#define DWinAPI_WaitForInputIdle DWinAPI::WaitForInputIdle
#define DWinAPI_MsgWaitForMultipleObjects DWinAPI::MsgWaitForMultipleObjects
#define DWinAPI_MsgWaitForMultipleObjectsEx DWinAPI::MsgWaitForMultipleObjectsEx
#define DWinAPI_WaitForDebugEvent DWinAPI::WaitForDebugEvent
#define DWinAPI_SignalObjectAndWait DWinAPI::SignalObjectAndWait

#define DWinAPI_SetCommConfig DWinAPI::SetCommConfig
#define DWinAPI_SetMailslotInfo DWinAPI::SetMailslotInfo
#define DWinAPI_GetFileType DWinAPI::GetFileType
#define DWinAPI_GetCompressedFileSizeW DWinAPI::GetCompressedFileSizeW

#define DWinAPI_CreateFileW DWinAPI::CreateFileW
#define DWinAPI_CreateFileA DWinAPI::CreateFileA
#define DWinAPI_FlushViewOfFile DWinAPI::FlushViewOfFile
#define DWinAPI_DeleteFileA DWinAPI::DeleteFileA
#define DWinAPI_DeleteFileW DWinAPI::DeleteFileW
#define DWinAPI_MoveFileA DWinAPI::MoveFileA
#define DWinAPI_MoveFileW DWinAPI::MoveFileW
#define DWinAPI_MoveFileExW DWinAPI::MoveFileExW
#define DWinAPI_FileTimeToLocalFileTime DWinAPI::FileTimeToLocalFileTime
#define DWinAPI_FileTimeToSystemTime DWinAPI::FileTimeToSystemTime
#define DWinAPI_SystemTimeToFileTime DWinAPI::SystemTimeToFileTime
#define DWinAPI_SystemTimeToTzSpecificLocalTime DWinAPI::SystemTimeToTzSpecificLocalTime
#define DWinAPI_TzSpecificLocalTimeToSystemTime DWinAPI::TzSpecificLocalTimeToSystemTime
#define DWinAPI_ReadFile DWinAPI::ReadFile
#define DWinAPI_WriteFile DWinAPI::WriteFile
#define DWinAPI_GetFileSizeEx DWinAPI::GetFileSizeEx
#define DWinAPI_SetFilePointerEx DWinAPI::SetFilePointerEx
#define DWinAPI_SetEndOfFile DWinAPI::SetEndOfFile
#define DWinAPI_FlushFileBuffers DWinAPI::FlushFileBuffers
#define DWinAPI_DeviceIoControl DWinAPI::DeviceIoControl
#define DWinAPI_CloseHandle DWinAPI::CloseHandle
#define DWinAPI_GetStdHandle DWinAPI::GetStdHandle
#define DWinAPI_CancelSynchronousIo DWinAPI::CancelSynchronousIo

#define DWinAPI_WaitForMultipleObjectsEx DWinAPI::WaitForMultipleObjectsEx
#define DWinAPI_CancelIo DWinAPI::CancelIo
#define DWinAPI_CancelIoEx DWinAPI::CancelIoEx
#define DWinAPI_SetFileCompletionNotificationModes DWinAPI::SetFileCompletionNotificationModes
#define DWinAPI_GetOverlappedResult DWinAPI::GetOverlappedResult
#define DWinAPI_ReadFileEx DWinAPI::ReadFileEx
#define DWinAPI_WriteFileEx DWinAPI::WriteFileEx
#define DWinAPI_QueueUserAPC DWinAPI::QueueUserAPC

#define DWinAPI_TrySubmitThreadpoolCallback DWinAPI::TrySubmitThreadpoolCallback

#define DWinAPI_CreateThreadpoolWork DWinAPI::CreateThreadpoolWork
#define DWinAPI_SubmitThreadpoolWork DWinAPI::SubmitThreadpoolWork
#define DWinAPI_WaitForThreadpoolWorkCallbacks DWinAPI::WaitForThreadpoolWorkCallbacks
#define DWinAPI_CloseThreadpoolWork DWinAPI::CloseThreadpoolWork

#define DWinAPI_CreateThreadpoolTimer DWinAPI::CreateThreadpoolTimer
#define DWinAPI_SetThreadpoolTimer DWinAPI::SetThreadpoolTimer
#define DWinAPI_IsThreadpoolTimerSet DWinAPI::IsThreadpoolTimerSet
#define DWinAPI_WaitForThreadpoolTimerCallbacks DWinAPI::WaitForThreadpoolTimerCallbacks
#define DWinAPI_CloseThreadpoolTimer DWinAPI::CloseThreadpoolTimer

#define DWinAPI_CreateThreadpoolWait DWinAPI::CreateThreadpoolWait
#define DWinAPI_SetThreadpoolWait DWinAPI::SetThreadpoolWait
#define DWinAPI_WaitForThreadpoolWaitCallbacks DWinAPI::WaitForThreadpoolWaitCallbacks
#define DWinAPI_CloseThreadpoolWait DWinAPI::CloseThreadpoolWait

#define DWinAPI_CreateThreadpoolIo DWinAPI::CreateThreadpoolIo
#define DWinAPI_StartThreadpoolIo DWinAPI::StartThreadpoolIo
#define DWinAPI_CancelThreadpoolIo DWinAPI::CancelThreadpoolIo
#define DWinAPI_CloseThreadpoolIo DWinAPI::CloseThreadpoolIo
#define DWinAPI_WaitForThreadpoolIoCallbacks DWinAPI::WaitForThreadpoolIoCallbacks

#define DWinAPI_LeaveCriticalSectionWhenCallbackReturns DWinAPI::LeaveCriticalSectionWhenCallbackReturns
#define DWinAPI_ReleaseMutexWhenCallbackReturns DWinAPI::ReleaseMutexWhenCallbackReturns
#define DWinAPI_ReleaseSemaphoreWhenCallbackReturns DWinAPI::ReleaseSemaphoreWhenCallbackReturns
#define DWinAPI_SetEventWhenCallbackReturns DWinAPI::SetEventWhenCallbackReturns
#define DWinAPI_FreeLibraryWhenCallbackReturns DWinAPI::FreeLibraryWhenCallbackReturns
#define DWinAPI_CallbackMayRunLong DWinAPI::CallbackMayRunLong
#define DWinAPI_DisassociateCurrentThreadFromCallback DWinAPI::DisassociateCurrentThreadFromCallback

#define DWinAPI_CreateThreadpool DWinAPI::CreateThreadpool
#define DWinAPI_SetThreadpoolThreadMinimum DWinAPI::SetThreadpoolThreadMinimum
#define DWinAPI_SetThreadpoolThreadMaximum DWinAPI::SetThreadpoolThreadMaximum
#define DWinAPI_CloseThreadpool DWinAPI::CloseThreadpool
#define DWinAPI_InitializeThreadpoolEnvironment DWinAPI::InitializeThreadpoolEnvironment
#define DWinAPI_DestroyThreadpoolEnvironment DWinAPI::DestroyThreadpoolEnvironment
#define DWinAPI_SetThreadpoolCallbackPool DWinAPI::SetThreadpoolCallbackPool
#define DWinAPI_SetThreadpoolCallbackRunsLong DWinAPI::SetThreadpoolCallbackRunsLong
#define DWinAPI_SetThreadpoolCallbackLibrary DWinAPI::SetThreadpoolCallbackLibrary

#define DWinAPI_CreateThreadpoolCleanupGroup DWinAPI::CreateThreadpoolCleanupGroup
#define DWinAPI_SetThreadpoolCallbackCleanupGroup DWinAPI::SetThreadpoolCallbackCleanupGroup
#define DWinAPI_CleanupGroupCancelCallback DWinAPI::CleanupGroupCancelCallback
#define DWinAPI_CloseThreadpoolCleanupGroupMembers DWinAPI::CloseThreadpoolCleanupGroupMembers
#define DWinAPI_CloseThreadpoolCleanupGroup DWinAPI::CloseThreadpoolCleanupGroup

#define DWinAPI_ConvertThreadToFiber DWinAPI::ConvertThreadToFiber
#define DWinAPI_ConvertThreadToFiberEx DWinAPI::ConvertThreadToFiberEx
#define DWinAPI_CreateFiber DWinAPI::CreateFiber
#define DWinAPI_CreateFiberEx DWinAPI::CreateFiberEx
#define DWinAPI_SwitchToFiber DWinAPI::SwitchToFiber
#define DWinAPI_DeleteFiber DWinAPI::DeleteFiber
#define DWinAPI_FlsAlloc DWinAPI::FlsAlloc
#define DWinAPI_FlsFree DWinAPI::FlsFree
#define DWinAPI_FlsGetValue DWinAPI::FlsGetValue
#define DWinAPI_FlsSetValue DWinAPI::FlsSetValue
#define DWinAPI_IsThreadAFiber DWinAPI::IsThreadAFiber
#define DWinAPI_GetCurrentFiber DWinAPI::GetCurrentFiber
#define DWinAPI_GetFiberData DWinAPI::GetFiberData

#define DWinAPI_GetCurrentProcessorNumber DWinAPI::GetCurrentProcessorNumber
#define DWinAPI_GetSystemInfo DWinAPI::GetSystemInfo
#define DWinAPI_GetLogicalProcessorInformation DWinAPI::GetLogicalProcessorInformation
#define DWinAPI_IsWow64Process DWinAPI::IsWow64Process
#define DWinAPI_GetNativeSystemInfo DWinAPI::GetNativeSystemInfo
#define DWinAPI_GlobalMemoryStatusEx DWinAPI::GlobalMemoryStatusEx
#define DWinAPI_GetNumaProcessorNode DWinAPI::GetNumaProcessorNode
#define DWinAPI_GetNumaHighestNodeNumber DWinAPI::GetNumaHighestNodeNumber
#define DWinAPI_GetNumaNodeProcessorMask DWinAPI::GetNumaNodeProcessorMask

#define DWinAPI_VirtualQuery DWinAPI::VirtualQuery
#define DWinAPI_VirtualQueryEx DWinAPI::VirtualQueryEx
#define DWinAPI_VirtualAlloc DWinAPI::VirtualAlloc
#define DWinAPI_VirtualAllocEx DWinAPI::VirtualAllocEx
#define DWinAPI_VirtualAllocExNuma DWinAPI::VirtualAllocExNuma
#define DWinAPI_GetLargePageMinimum DWinAPI::GetLargePageMinimum
#define DWinAPI_VirtualFree DWinAPI::VirtualFree
#define DWinAPI_VirtualFreeEx DWinAPI::VirtualFreeEx
#define DWinAPI_VirtualProtect DWinAPI::VirtualProtect
#define DWinAPI_VirtualProtectEx DWinAPI::VirtualProtectEx
#define DWinAPI_VirtualLock DWinAPI::VirtualLock
#define DWinAPI_VirtualUnlock DWinAPI::VirtualUnlock
#define DWinAPI_AllocateUserPhysicalPages DWinAPI::AllocateUserPhysicalPages
#define DWinAPI_MapUserPhysicalPages DWinAPI::MapUserPhysicalPages
#define DWinAPI_FreeUserPhysicalPages DWinAPI::FreeUserPhysicalPages

#define DWinAPI_CreateFileMappingW DWinAPI::CreateFileMappingW
#define DWinAPI_MapViewOfFile DWinAPI::MapViewOfFile
#define DWinAPI_MapViewOfFileEx DWinAPI::MapViewOfFileEx
#define DWinAPI_UnmapViewOfFile DWinAPI::UnmapViewOfFile

#define DWinAPI_GetProcessHeap DWinAPI::GetProcessHeap
#define DWinAPI_HeapCreate DWinAPI::HeapCreate
#define DWinAPI_HeapAlloc DWinAPI::HeapAlloc
#define DWinAPI_HeapReAlloc DWinAPI::HeapReAlloc
#define DWinAPI_HeapSize DWinAPI::HeapSize
#define DWinAPI_HeapFree DWinAPI::HeapFree
#define DWinAPI_HeapDestroy DWinAPI::HeapDestroy
#define DWinAPI_HeapSetInformation DWinAPI::HeapSetInformation
#define DWinAPI_HeapQueryInformation DWinAPI::HeapQueryInformation

#define DWinAPI_Heap32First DWinAPI::Heap32First
#define DWinAPI_Heap32Next DWinAPI::Heap32Next
#define DWinAPI_Heap32ListFirst DWinAPI::Heap32ListFirst
#define DWinAPI_Heap32ListNext DWinAPI::Heap32ListNext
#define DWinAPI_GetProcessHeaps DWinAPI::GetProcessHeaps
#define DWinAPI_HeapValidate DWinAPI::HeapValidate
#define DWinAPI_HeapCompact DWinAPI::HeapCompact
#define DWinAPI_HeapLock DWinAPI::HeapLock
#define DWinAPI_HeapUnlock DWinAPI::HeapUnlock
#define DWinAPI_HeapWalk DWinAPI::HeapWalk

#define DWinAPI_LocalAlloc DWinAPI::LocalAlloc
#define DWinAPI_LocalFlags DWinAPI::LocalFlags
#define DWinAPI_LocalSize DWinAPI::LocalSize
#define DWinAPI_LocalReAlloc DWinAPI::LocalReAlloc
#define DWinAPI_LocalLock DWinAPI::LocalLock
#define DWinAPI_LocalUnlock DWinAPI::LocalUnlock
#define DWinAPI_LocalFree DWinAPI::LocalFree

#define DWinAPI_GlobalAlloc DWinAPI::GlobalAlloc
#define DWinAPI_GlobalFlags DWinAPI::GlobalFlags
#define DWinAPI_GlobalSize DWinAPI::GlobalSize
#define DWinAPI_GlobalReAlloc DWinAPI::GlobalReAlloc
#define DWinAPI_GlobalLock DWinAPI::GlobalLock
#define DWinAPI_GlobalUnlock DWinAPI::GlobalUnlock
#define DWinAPI_GlobalFree DWinAPI::GlobalFree

#define DWinAPI_LoadLibraryW DWinAPI::LoadLibraryW
#define DWinAPI_LoadLibraryExW DWinAPI::LoadLibraryExW
#define DWinAPI_FreeLibrary DWinAPI::FreeLibrary
#define DWinAPI_FreeLibraryAndExitThread DWinAPI::FreeLibraryAndExitThread
// 注: vsnwprintf_s / vscwprintf NDEBUG 路径已经走 DWinAPI:: (UCRT 名以 _ 开头,
// 没法做 raw symbol macro), 这里 non-NDEBUG 同样.
#define DWinAPI_GetModuleHandleW DWinAPI::GetModuleHandleW
#define DWinAPI_GetModuleHandleExW DWinAPI::GetModuleHandleExW
#define DWinAPI_GetModuleFileNameW DWinAPI::GetModuleFileNameW
#define DWinAPI_GetSystemDirectoryW DWinAPI::GetSystemDirectoryW
#define DWinAPI_GetTempPathA DWinAPI::GetTempPathA
#define DWinAPI_GetTempPathW DWinAPI::GetTempPathW
#define DWinAPI_GetWindowsDirectoryW DWinAPI::GetWindowsDirectoryW
#define DWinAPI_GetShortPathNameW DWinAPI::GetShortPathNameW
#define DWinAPI_SHGetSpecialFolderLocation DWinAPI::SHGetSpecialFolderLocation
#define DWinAPI_SHGetPathFromIDListW DWinAPI::SHGetPathFromIDListW
#define DWinAPI_GetProcAddress DWinAPI::GetProcAddress
#define DWinAPI_DisableThreadLibraryCalls DWinAPI::DisableThreadLibraryCalls

#define DWinAPI_TlsAlloc DWinAPI::TlsAlloc
#define DWinAPI_TlsSetValue DWinAPI::TlsSetValue
#define DWinAPI_TlsGetValue DWinAPI::TlsGetValue
#define DWinAPI_TlsFree DWinAPI::TlsFree

#define DWinAPI_SetWindowsHookExW DWinAPI::SetWindowsHookExW
#define DWinAPI_UnhookWindowsHookEx DWinAPI::UnhookWindowsHookEx
#define DWinAPI_CreateRemoteThread DWinAPI::CreateRemoteThread
#define DWinAPI_ReadProcessMemory DWinAPI::ReadProcessMemory
#define DWinAPI_WriteProcessMemory DWinAPI::WriteProcessMemory

#define DWinAPI_WriteConsoleW DWinAPI::WriteConsoleW
#define DWinAPI_WriteConsoleInputW DWinAPI::WriteConsoleInputW
#define DWinAPI_WriteConsoleOutputW DWinAPI::WriteConsoleOutputW
#define DWinAPI_WriteConsoleOutputAttribute DWinAPI::WriteConsoleOutputAttribute
#define DWinAPI_WriteConsoleOutputCharacterW DWinAPI::WriteConsoleOutputCharacterW

#define DWinAPI_ReadConsoleW DWinAPI::ReadConsoleW
#define DWinAPI_ReadConsoleInputW DWinAPI::ReadConsoleInputW
#define DWinAPI_ReadConsoleOutputW DWinAPI::ReadConsoleOutputW
#define DWinAPI_ReadConsoleOutputAttribute DWinAPI::ReadConsoleOutputAttribute
#define DWinAPI_ReadConsoleOutputCharacterW DWinAPI::ReadConsoleOutputCharacterW

#define DWinAPI_SetConsoleActiveScreenBuffer DWinAPI::SetConsoleActiveScreenBuffer
#define DWinAPI_SetConsoleCP DWinAPI::SetConsoleCP
#define DWinAPI_SetConsoleCtrlHandler DWinAPI::SetConsoleCtrlHandler
#define DWinAPI_SetConsoleCursorInfo DWinAPI::SetConsoleCursorInfo
#define DWinAPI_SetConsoleCursorPosition DWinAPI::SetConsoleCursorPosition
#define DWinAPI_SetConsoleDisplayMode DWinAPI::SetConsoleDisplayMode
#define DWinAPI_SetConsoleHistoryInfo DWinAPI::SetConsoleHistoryInfo
#define DWinAPI_SetConsoleMode DWinAPI::SetConsoleMode
#define DWinAPI_SetConsoleOutputCP DWinAPI::SetConsoleOutputCP
#define DWinAPI_SetConsoleScreenBufferInfoEx DWinAPI::SetConsoleScreenBufferInfoEx
#define DWinAPI_SetConsoleScreenBufferSize DWinAPI::SetConsoleScreenBufferSize
#define DWinAPI_SetConsoleTextAttribute DWinAPI::SetConsoleTextAttribute
#define DWinAPI_SetConsoleTitleW DWinAPI::SetConsoleTitleW
#define DWinAPI_SetConsoleWindowInfo DWinAPI::SetConsoleWindowInfo

#define DWinAPI_GetConsoleAliasW DWinAPI::GetConsoleAliasW
#define DWinAPI_GetConsoleAliasesW DWinAPI::GetConsoleAliasesW
#define DWinAPI_GetConsoleAliasesLengthW DWinAPI::GetConsoleAliasesLengthW
#define DWinAPI_GetConsoleAliasExesW DWinAPI::GetConsoleAliasExesW
#define DWinAPI_GetConsoleAliasExesLengthW DWinAPI::GetConsoleAliasExesLengthW
#define DWinAPI_GetConsoleCP DWinAPI::GetConsoleCP
#define DWinAPI_GetConsoleCursorInfo DWinAPI::GetConsoleCursorInfo
#define DWinAPI_GetConsoleDisplayMode DWinAPI::GetConsoleDisplayMode
#define DWinAPI_GetConsoleFontSize DWinAPI::GetConsoleFontSize
#define DWinAPI_GetConsoleHistoryInfo DWinAPI::GetConsoleHistoryInfo
#define DWinAPI_GetConsoleMode DWinAPI::GetConsoleMode
#define DWinAPI_GetConsoleOriginalTitleW DWinAPI::GetConsoleOriginalTitleW
#define DWinAPI_GetConsoleOutputCP DWinAPI::GetConsoleOutputCP
#define DWinAPI_GetConsoleProcessList DWinAPI::GetConsoleProcessList
#define DWinAPI_GetConsoleScreenBufferInfo DWinAPI::GetConsoleScreenBufferInfo
#define DWinAPI_GetConsoleScreenBufferInfoEx DWinAPI::GetConsoleScreenBufferInfoEx
#define DWinAPI_GetConsoleSelectionInfo DWinAPI::GetConsoleSelectionInfo
#define DWinAPI_GetConsoleTitleW DWinAPI::GetConsoleTitleW
#define DWinAPI_GetConsoleWindow DWinAPI::GetConsoleWindow

#endif


#endif  // BUILD_FOR_WINDOWS

