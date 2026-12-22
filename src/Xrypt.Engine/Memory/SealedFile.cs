using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Xrypt.Engine.Memory;

/// <summary>
/// A file in memory (<c>memfd_create</c>) whose content can never change again, for what a closed child has to run or read.
/// It lies in no folder, so another program of this account cannot put its own file in its place. The way to it is the
/// descriptor, which this process has and a child inherits when it is started with it
/// (<see cref="Rpc.SessionSweeper.StartWithParentDeathSignalAsync"/>). Even with a descriptor nobody can write to it.
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed class SealedFile : IDisposable
{
    private const uint MfdCloexec = 0x1;
    private const uint MfdAllowSealing = 0x2;
    private const uint MfdExec = 0x10; // since Linux 6.3, which can be told to make files that never run without it
    private const int SetDescriptorFlags = 2; // F_SETFD
    private const int CloseOnExec = 1; // FD_CLOEXEC
    private const int AddSeals = 1033; // F_ADD_SEALS
    private const int AllSeals = 0xF; // no more seals, no shrinking, no growing, no writing

    private readonly SafeFileHandle _file;

    private SealedFile(SafeFileHandle file, string sha256)
    {
        _file = file;
        Sha256 = sha256;
    }

    /// <summary>Gets the SHA-256 of the content as uppercase hex.</summary>
    public string Sha256 { get; }

    /// <summary>Gets the path at which this process, and a child that inherits the file, opens or runs it.</summary>
    public string Path => $"/proc/self/fd/{_file.DangerousGetHandle()}";

    /// <summary>Copies <paramref name="content"/> to its end into a new file with <paramref name="mode"/> and seals it.</summary>
    /// <exception cref="IOException">The system made no such file.</exception>
    public static SealedFile Create(Stream content, UnixFileMode mode)
    {
        SafeFileHandle? file = null;
        try
        {
            byte[] name = [.. "xrypt"u8, 0];
            int descriptor = memfd_create(name, MfdCloexec | MfdAllowSealing | MfdExec);
            if (descriptor < 0)
            {
                descriptor = memfd_create(name, MfdCloexec | MfdAllowSealing); // an older kernel
            }

            file = descriptor < 0 ? throw new IOException("A file in memory could not be made.") : new SafeFileHandle(descriptor, ownsHandle: true);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] block = new byte[1024 * 1024];
            long at = 0;
            for (int read; (read = content.Read(block)) > 0; at += read)
            {
                hash.AppendData(block, 0, read);
                RandomAccess.Write(file, block.AsSpan(0, read), at);
            }

            CryptographicOperations.ZeroMemory(block); // the config file holds the login of the session
            File.SetUnixFileMode(file, mode);
            if (fcntl(descriptor, AddSeals, AllSeals) != 0)
            {
                throw new IOException("A file in memory could not be sealed.");
            }

            return new SealedFile(file, Convert.ToHexString(hash.GetHashAndReset()));
        }
        catch (Exception ex)
        {
            file?.Dispose();
            if (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                throw new IOException("This system makes no files in memory.", ex);
            }

            throw;
        }
    }

    /// <summary>Lets the children started from now on inherit the file, or no longer. It is on only while the one child is
    /// started. Another child that starts in that moment gets a file it can neither write to nor read secrets of value
    /// from: the login in it works only with the client certificate, which stays in this process.</summary>
    public void SetInherited(bool inherited)
    {
        if (fcntl((int)_file.DangerousGetHandle(), SetDescriptorFlags, inherited ? 0 : CloseOnExec) != 0)
        {
            throw new IOException("A file in memory could not be handed to a child.");
        }
    }

    public void Dispose() => _file.Dispose();

    [DllImport("libc", SetLastError = true)]
    private static extern int memfd_create(byte[] name, uint flags);

    [DllImport("libc", SetLastError = true)]
    private static extern int fcntl(int descriptor, int command, int argument);
}
