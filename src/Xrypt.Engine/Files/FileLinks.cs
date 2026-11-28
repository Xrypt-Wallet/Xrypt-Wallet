using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Xrypt.Engine.Files;

/// <summary>
/// Reports how many hard links a file has and which file a path resolves to. Overwriting a file through one
/// name changes it under all of them, so <see cref="AtomicReplace"/> checks here before overwriting a displaced
/// vault and unlinks the name instead when it is not the only one.
/// </summary>
internal static class FileLinks
{
    /// <param name="Count">The number of hard links; an ordinary file has 1.</param>
    /// <param name="Identity">The volume plus the file number on it, equal for every name of the same file.</param>
    internal readonly record struct Info(int Count, string Identity);

    /// <summary>Returns the link count and identity of <paramref name="path"/>, or null when the file is missing,
    /// cannot be opened or the system has no stat. Does not throw.</summary>
    internal static Info? Read(string path)
    {
        try
        {
            return OperatingSystem.IsWindows() ? ReadWindows(path) : ReadUnix(path);
        }
        catch
        {
            return null; // unknown, and the caller chooses how to treat that
        }
    }

    /// <summary>Runs stat(1) once, as the owner lookup does, which avoids depending on a struct layout that varies
    /// between libc builds and architectures. The output is the link count followed by device:inode.</summary>
    private static Info? ReadUnix(string path)
    {
        string? output = Rpc.SessionSweeper.Stat("%h %d:%i", "%l %d:%i", path);
        if (output is null)
        {
            return null;
        }

        string[] parts = output.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length == 2
               && int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out int count)
               && count >= 1
               && IsDeviceAndInode(parts[1])
            ? new Info(count, parts[1])
            : null;
    }

    private static bool IsDeviceAndInode(string text)
    {
        int colon = text.IndexOf(':');
        return colon > 0 && colon < text.Length - 1
               && text.AsSpan(0, colon).IndexOfAnyExceptInRange('0', '9') < 0
               && text.AsSpan(colon + 1).IndexOfAnyExceptInRange('0', '9') < 0;
    }

    private static Info? ReadWindows(string path)
    {
        using SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (!GetFileInformationByHandle(handle, out ByHandleFileInformation info) || info.NumberOfLinks < 1)
        {
            return null;
        }

        string identity = string.Create(
            CultureInfo.InvariantCulture, $"{info.VolumeSerialNumber:X8}:{info.FileIndexHigh:X8}{info.FileIndexLow:X8}");
        return new Info((int)Math.Min(info.NumberOfLinks, int.MaxValue), identity);
    }

    /// <summary>Mirrors BY_HANDLE_FILE_INFORMATION from fileapi.h: thirteen 32-bit fields, 52 bytes on every
    /// Windows version. A FILETIME is two of those fields; a 64-bit member would align to 8 and shift the rest.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation information);
}
