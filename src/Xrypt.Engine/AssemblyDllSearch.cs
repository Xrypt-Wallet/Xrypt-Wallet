using System.Runtime.InteropServices;

// System DLLs called from this assembly (kernel32, user32, advapi32, iphlpapi, wtsapi32 and others) load from the
// Windows system folder and not from the program folder. Some of these names, such as iphlpapi.dll and wtsapi32.dll,
// are not on the list Windows always takes from the system folder, so a planted copy could otherwise load into the
// wallet. Linux and macOS ignore the attribute.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
