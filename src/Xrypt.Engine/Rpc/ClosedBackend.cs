using System.Diagnostics;
using System.Runtime.Versioning;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Rpc;

/// <summary>What a look at a backend that was started closed shows.</summary>
internal enum BackendAccess
{
    /// <summary>The kernel keeps this account's programs out of it, and nobody traces it. Also a child that has ended.</summary>
    Closed,

    /// <summary>Other programs may get into it, or it never became the backend.</summary>
    Open,

    /// <summary>The system hides it from this program, so nothing can be said about it.</summary>
    Hidden,
}

/// <summary>
/// Starts monero-wallet-rpc on Linux so that no other program of this account can read its memory, for Enhanced
/// Security.
/// <para>
/// The program cannot mark another process as not dumpable, and the flag would not survive an exec. But the kernel starts
/// a program not dumpable when its file may be run and not read, so the backend runs from a private copy with the mode
/// 0100. <c>setpriv</c>, which starts the backend so that it dies with the program, runs from such a copy as well;
/// otherwise the process would be open for the moment before it becomes the backend. This process has closed itself
/// first (<see cref="LinuxHardening.CloseSelf"/>), and the child shares its memory until the first exec, so there is no
/// moment at which the child is open.
/// </para>
/// <para>
/// The copies and the config file lie in memory and not in the session folder (<see cref="SealedFile"/>). A program of this
/// account can rename its own file over any file there, and would then be the backend that receives the seed, or could
/// drop the line of the config file that names the only client the backend answers.
/// </para>
/// </summary>
internal static class ClosedBackend
{
    /// <summary>How long the child may take to become the backend.</summary>
    private static readonly TimeSpan StartLimit = TimeSpan.FromSeconds(10);

    private static ReadOnlySpan<byte> ElfMagic => [0x7F, (byte)'E', (byte)'L', (byte)'F'];

    /// <summary>The files one launch runs and reads. The child keeps those it inherited.</summary>
    [SupportedOSPlatform("linux")]
    internal sealed class Copies(SealedFile backend, SealedFile? setpriv) : IDisposable
    {
        private SealedFile? _config;

        /// <summary>Gets the path at which the child runs the backend.</summary>
        public string Backend => backend.Path;

        /// <summary>Gets the hash of the bytes that run, to be checked instead of the file they were copied from.</summary>
        public string BackendSha256 => backend.Sha256;

        public string? Setpriv => setpriv?.Path;

        /// <summary>Gets what the child has to inherit. It runs setpriv before it needs any of these.</summary>
        public IReadOnlyList<SealedFile> Inherited => _config is null ? [backend] : [backend, _config];

        /// <summary>Keeps <paramref name="config"/> for the backend, zeroes it, and returns the path at which the child reads
        /// it.</summary>
        /// <exception cref="IOException">The system made no such file.</exception>
        public string AddConfig(byte[] config)
        {
            try
            {
                using var content = new MemoryStream(config, writable: false);
                _config = SealedFile.Create(content, UnixFileMode.UserRead);
                return _config.Path;
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(config);
            }
        }

        public void Dispose()
        {
            backend.Dispose();
            setpriv?.Dispose();
            _config?.Dispose();
        }
    }

    /// <summary>Copies the backend, and <paramref name="setpriv"/> when there is one, into files that may be run but not
    /// read. Returns null when that cannot work: a script needs an interpreter that reads it, and the system can refuse
    /// such files.</summary>
    [SupportedOSPlatform("linux")]
    internal static Copies? Prepare(string backend, string? setpriv)
    {
        SealedFile? copy = null;
        try
        {
            if (!IsElf(backend))
            {
                return null;
            }

            copy = Copy(backend);
            return new Copies(copy, setpriv is null ? null : Copy(setpriv));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            copy?.Dispose();
            return null;
        }
    }

    /// <summary>
    /// Waits until <paramref name="child"/> runs the program <paramref name="backend"/> (setpriv has replaced itself with
    /// it) and returns whether the kernel then keeps this account's programs out of it and none of them traces it. A
    /// tracer that attached to the child earlier would keep its hold, so it counts as open. A child that ended counts as
    /// closed: there is nothing to read, and the launch reports the exit. One that another program stopped never becomes the
    /// backend, and counts as open.
    /// <para>
    /// Where <c>/proc</c> hides processes (<c>hidepid</c>), a closed child is hidden from the start. That it is hidden shows
    /// that this account may not trace it, but not whether a tracer that came earlier still does, so it does not count as
    /// closed.
    /// </para>
    /// </summary>
    internal static async Task<BackendAccess> LookOnceRunningAsync(Process child, string backend, CancellationToken ct)
    {
        string name = Path.GetFileName(backend);
        name = name.Length > 15 ? name[..15] : name; // the length the kernel keeps
        var watch = Stopwatch.StartNew();
        while (!child.HasExited)
        {
            string? running = NameOf(child.Id);
            if (running == name)
            {
                return (LinuxHardening.IsClosed(child.Id) && !LinuxHardening.IsTraced(child.Id)) || child.HasExited
                    ? BackendAccess.Closed : BackendAccess.Open;
            }

            if (running is null && !child.HasExited && IsProcHiding())
            {
                return BackendAccess.Hidden;
            }

            if (watch.Elapsed > StartLimit)
            {
                return BackendAccess.Open;
            }

            await Task.Delay(5, ct).ConfigureAwait(false);
        }

        return BackendAccess.Closed;
    }

    private static bool IsProcHiding()
    {
        try
        {
            return LinuxHardening.HidesProcesses(File.ReadLines("/proc/self/mountinfo"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string? NameOf(int pid)
    {
        try
        {
            return File.ReadAllText($"/proc/{pid}/comm").TrimEnd('\n');
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // it has just ended, or /proc hides it
        }
    }

    private static bool IsElf(string path)
    {
        using FileStream file = File.OpenRead(path);
        Span<byte> start = stackalloc byte[4];
        return file.ReadAtLeast(start, start.Length, throwOnEndOfStream: false) == start.Length && start.SequenceEqual(ElfMagic);
    }

    [SupportedOSPlatform("linux")]
    private static SealedFile Copy(string program)
    {
        using FileStream content = File.OpenRead(program);
        return SealedFile.Create(content, UnixFileMode.UserExecute);
    }
}
