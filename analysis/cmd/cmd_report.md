# Malware Analysis Report: cmd.exe

## Executive Summary
- **File Name:** `cmd.exe`
- **File Size:** 339,968 bytes
- **Architecture:** x64 (64-bit)
- **Compile Timestamp:** 1978-01-22T10:01:42+00:00
- **Overall Entropy:** 5.9072 / 8.0
- **Packing Status:** ✅ Clean / Unpacked

## Hashes
- **MD5:** `d538abd9a1faa0808f1c7c9b4de9a5fa`
- **SHA1:** `b1e136ca639b0880d210dc06ec85c956e7ab1dfe`
- **SHA256:** `ccd79a7568ea9240ccd6fe124807b9d3e4dbc3a4cf92954299ac3029f4a91d02`
- **ImpHash:** `b0f049c014592b156eb1fa857e99ceb9`

## Behavioral Capabilities (Static Import Mapping)
- **Memory Manipulation:** `virtualalloc`
- **Dynamic API Resolution:** `loadlibraryexw, getprocaddress`
- **Anti-Debugging & Evasion:** `isdebuggerpresent, outputdebugstringw, ntqueryinformationprocess, queryperformancecounter`
- **Execution & Process Spawning:** `createprocessw`
- **File & Directory Drop/Traversal:** `createfilew, writefile, copyfilew`

## Suspicious Indicators & Triage Alerts
- ⚠️ Capability 'Memory Manipulation': virtualalloc
- ⚠️ Capability 'Dynamic API Resolution': loadlibraryexw, getprocaddress
- ⚠️ Capability 'Anti-Debugging & Evasion': isdebuggerpresent, outputdebugstringw, ntqueryinformationprocess, queryperformancecounter
- ⚠️ Capability 'Execution & Process Spawning': createprocessw
- ⚠️ Capability 'File & Directory Drop/Traversal': createfilew, writefile, copyfilew

## PE Section Table
| Name | Virtual Addr | Raw Size | Entropy | Flags |
| :--- | :--- | :--- | :--- | :--- |
| `.text` | `0x1000` | 229,376 | 6.2951 | EXEC |
| `fothk` | `0x39000` | 4,096 | 0.0159 | EXEC |
| `.rdata` | `0x3a000` | 40,960 | 4.9205 | RO |
| `.data` | `0x44000` | 4,096 | 0.5535 | WRITE |
| `.pdata` | `0x61000` | 12,288 | 4.3713 | RO |
| `.didat` | `0x64000` | 4,096 | 0.2394 | WRITE |
| `.rsrc` | `0x65000` | 36,864 | 4.1218 | RO |
| `.reloc` | `0x6e000` | 4,096 | 1.1069 | RO |

## Key Imported Libraries & APIs
### `api-ms-win-core-apiquery-l1-1-0.dll` (1 imports)
- `ApiSetQueryApiSetPresence`

### `api-ms-win-core-console-l1-1-0.dll` (6 imports)
- `WriteConsoleW`
- `GetConsoleOutputCP`
- `ReadConsoleW`
- `GetConsoleMode`
- `SetConsoleMode`
- `SetConsoleCtrlHandler`

### `api-ms-win-core-console-l2-1-0.dll` (7 imports)
- `SetConsoleCursorPosition`
- `ScrollConsoleScreenBufferW`
- `FillConsoleOutputAttribute`
- `SetConsoleTextAttribute`
- `GetConsoleScreenBufferInfo`
- `FlushConsoleInputBuffer`
- `FillConsoleOutputCharacterW`

### `api-ms-win-core-console-l2-2-0.dll` (2 imports)
- `SetConsoleTitleW`
- `GetConsoleTitleW`

### `api-ms-win-core-console-l3-2-0.dll` (1 imports)
- `GetConsoleWindow`

### `api-ms-win-core-datetime-l1-1-0.dll` (2 imports)
- `GetDateFormatW`
- `GetTimeFormatW`

### `api-ms-win-core-debug-l1-1-0.dll` (3 imports)
- `OutputDebugStringW`
- `DebugBreak`
- `IsDebuggerPresent`

### `api-ms-win-core-delayload-l1-1-0.dll` (1 imports)
- `DelayLoadFailureHook`

### `api-ms-win-core-delayload-l1-1-1.dll` (1 imports)
- `ResolveDelayLoadedAPI`

### `api-ms-win-core-errorhandling-l1-1-0.dll` (5 imports)
- `SetUnhandledExceptionFilter`
- `SetErrorMode`
- `UnhandledExceptionFilter`
- `GetLastError`
- `SetLastError`

### `api-ms-win-core-file-l1-1-0.dll` (27 imports)
- `GetDiskFreeSpaceExW`
- `FindFirstFileExW`
- `GetFullPathNameW`
- `FindFirstFileW`
- `CreateDirectoryW`
- `GetFileAttributesExW`
- `GetDriveTypeW`
- `FindClose`
- *... and 19 more functions*

### `api-ms-win-core-file-l2-1-0.dll` (5 imports)
- `GetFileInformationByHandleEx`
- `MoveFileExW`
- `CreateHardLinkW`
- `CreateSymbolicLinkW`
- `MoveFileWithProgressW`

### `api-ms-win-core-file-l2-1-2.dll` (1 imports)
- `CopyFileW`

### `api-ms-win-core-handle-l1-1-0.dll` (2 imports)
- `CloseHandle`
- `DuplicateHandle`

### `api-ms-win-core-heap-l1-1-0.dll` (6 imports)
- `HeapSize`
- `HeapSetInformation`
- `HeapReAlloc`
- `HeapAlloc`
- `GetProcessHeap`
- `HeapFree`

### `api-ms-win-core-heap-l2-1-0.dll` (3 imports)
- `GlobalFree`
- `GlobalAlloc`
- `LocalFree`

### `api-ms-win-core-interlocked-l1-1-0.dll` (1 imports)
- `InitializeSListHead`

### `api-ms-win-core-io-l1-1-0.dll` (1 imports)
- `DeviceIoControl`

### `api-ms-win-core-libraryloader-l1-2-0.dll` (6 imports)
- `LoadLibraryExW`
- `GetModuleFileNameA`
- `GetModuleFileNameW`
- `GetModuleHandleW`
- `GetProcAddress`
- `GetModuleHandleExW`

### `api-ms-win-core-localization-l1-2-0.dll` (7 imports)
- `GetACP`
- `GetLocaleInfoW`
- `FormatMessageW`
- `GetThreadLocale`
- `GetCPInfo`
- `SetThreadLocale`
- `GetUserDefaultLCID`

### `api-ms-win-core-memory-l1-1-0.dll` (4 imports)
- `VirtualQuery`
- `ReadProcessMemory`
- `VirtualFree`
- `VirtualAlloc`

### `api-ms-win-core-misc-l1-1-0.dll` (2 imports)
- `lstrcmpW`
- `lstrcmpiW`

### `api-ms-win-core-processenvironment-l1-1-0.dll` (11 imports)
- `GetStdHandle`
- `GetEnvironmentVariableW`
- `GetCommandLineW`
- `GetEnvironmentStringsW`
- `FreeEnvironmentStringsW`
- `SetEnvironmentVariableW`
- `SetEnvironmentStringsW`
- `SearchPathW`
- `ExpandEnvironmentStringsW`
- `SetCurrentDirectoryW`
- `GetCurrentDirectoryW`

### `api-ms-win-core-processenvironment-l1-2-0.dll` (1 imports)
- `NeedCurrentDirectoryForExePathW`

### `api-ms-win-core-processthreads-l1-1-0.dll` (13 imports)
- `GetCurrentThreadId`
- `OpenThread`
- `GetCurrentProcessId`
- `GetCurrentProcess`
- `GetExitCodeProcess`
- `InitializeProcThreadAttributeList`
- `ResumeThread`
- `UpdateProcThreadAttribute`
- *... and 5 more functions*

### `api-ms-win-core-processthreads-l1-1-1.dll` (1 imports)
- `IsProcessorFeaturePresent`

### `api-ms-win-core-processtopology-l1-1-0.dll` (1 imports)
- `GetThreadGroupAffinity`

### `api-ms-win-core-profile-l1-1-0.dll` (1 imports)
- `QueryPerformanceCounter`

### `api-ms-win-core-registry-l1-1-0.dll` (9 imports)
- `RegDeleteKeyExW`
- `RegQueryValueExW`
- `RegGetValueW`
- `RegEnumKeyExW`
- `RegCreateKeyExW`
- `RegDeleteValueW`
- `RegCloseKey`
- `RegOpenKeyExW`
- `RegSetValueExW`

### `api-ms-win-core-string-l1-1-0.dll` (3 imports)
- `MultiByteToWideChar`
- `CompareStringOrdinal`
- `WideCharToMultiByte`

### `api-ms-win-core-synch-l1-1-0.dll` (17 imports)
- `ReleaseSemaphore`
- `CreateSemaphoreExW`
- `InitializeCriticalSection`
- `LeaveCriticalSection`
- `DeleteCriticalSection`
- `AcquireSRWLockShared`
- `CreateMutexExW`
- `InitializeCriticalSectionEx`
- *... and 9 more functions*

### `api-ms-win-core-synch-l1-2-0.dll` (2 imports)
- `InitOnceComplete`
- `InitOnceBeginInitialize`

### `api-ms-win-core-sysinfo-l1-1-0.dll` (6 imports)
- `SetLocalTime`
- `GetSystemTime`
- `GetLocalTime`
- `GetWindowsDirectoryW`
- `GetSystemTimeAsFileTime`
- `GetVersion`

### `api-ms-win-core-systemtopology-l1-1-0.dll` (2 imports)
- `GetNumaNodeProcessorMaskEx`
- `GetNumaHighestNodeNumber`

### `api-ms-win-core-threadpool-l1-2-0.dll` (4 imports)
- `CreateThreadpoolTimer`
- `SetThreadpoolTimer`
- `CloseThreadpoolTimer`
- `WaitForThreadpoolTimerCallbacks`

### `api-ms-win-core-timezone-l1-1-0.dll` (2 imports)
- `FileTimeToSystemTime`
- `SystemTimeToFileTime`

### `api-ms-win-crt-private-l1-1-0.dll` (81 imports)
- `_o__get_initial_narrow_environment`
- `_o__get_osfhandle`
- `_o__getch`
- `_o__initialize_narrow_environment`
- `_o__initialize_onexit_table`
- `_o__invalid_parameter_noinfo`
- `_o__open_osfhandle`
- `_o__pclose`
- *... and 73 more functions*

### `api-ms-win-crt-runtime-l1-1-0.dll` (4 imports)
- `_initterm`
- `_initterm_e`
- `_register_thread_local_exe_atexit_callback`
- `_c_exit`

### `api-ms-win-crt-string-l1-1-0.dll` (4 imports)
- `wcscmp`
- `wcsncmp`
- `memset`
- `wcsspn`

### `api-ms-win-crt-time-l1-1-0.dll` (1 imports)
- `_time32`

### `api-ms-win-eventing-provider-l1-1-0.dll` (4 imports)
- `EventWriteTransfer`
- `EventUnregister`
- `EventRegister`
- `EventSetInformation`

### `api-ms-win-security-base-l1-1-0.dll` (3 imports)
- `GetSecurityDescriptorOwner`
- `GetFileSecurityW`
- `RevertToSelf`

### `ntdll.dll` (22 imports)
- `RtlLookupFunctionEntry`
- `RtlVirtualUnwind`
- `NtOpenProcessToken`
- `RtlReleaseRelativeName`
- `RtlCreateUnicodeStringFromAsciiz`
- `NtClose`
- `NtOpenThreadToken`
- `NtCancelSynchronousIoFile`
- *... and 14 more functions*
