using System.Runtime.InteropServices;

// Every system DLL this assembly calls (kernel32, user32, advapi32, iphlpapi, wtsapi32 and others) is loaded from
// the Windows system folder, never from the program folder, because a file planted there under one of those names
// by another account (iphlpapi.dll and wtsapi32.dll are not among the DLLs Windows always loads from the system
// folder) would otherwise be loaded into the wallet. No effect on Linux and macOS.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
