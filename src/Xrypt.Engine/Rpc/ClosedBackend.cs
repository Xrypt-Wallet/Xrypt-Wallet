using System.Diagnostics;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Rpc;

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
/// </summary>
internal static class ClosedBackend
{
    /// <summary>The folder of the copies in the session folder. They are deleted once the backend runs.</summary>
    private const string FolderName = "bin";

    /// <summary>How long the child may take to become the backend.</summary>
    private static readonly TimeSpan StartLimit = TimeSpan.FromSeconds(10);

    private static ReadOnlySpan<byte> ElfMagic => [0x7F, (byte)'E', (byte)'L', (byte)'F'];

    /// <summary>The copies one launch runs.</summary>
    internal sealed record Copies(string Folder, string Backend, string? Setpriv);

    /// <summary>Copies the backend, and <paramref name="setpriv"/> when there is one, into <paramref name="sessionDir"/>
    /// as files that may be run but not read. Returns null when that cannot work: a script needs an interpreter that
    /// reads it, and a copy can fail.</summary>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    internal static Copies? Prepare(string backend, string? setpriv, string sessionDir)
    {
        string folder = Path.Combine(sessionDir, FolderName);
        try
        {
            if (!IsElf(backend))
            {
                return null;
            }

            Files.RestrictedFiles.EnsureDirectory(folder);
            return new Copies(folder, Copy(backend, folder), setpriv is null ? null : Copy(setpriv, folder));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Remove(folder);
            return null;
        }
    }

    /// <summary>Deletes the copies. A running program keeps its deleted file.</summary>
    internal static void Remove(string folder)
    {
        try
        {
            Directory.Delete(folder, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // it goes with the session folder
        }
    }

    /// <summary>
    /// Waits until <paramref name="child"/> runs the program <paramref name="backend"/> (setpriv has replaced itself with
    /// it) and returns whether the kernel then keeps this account's programs out of it and none of them traces it. A
    /// tracer that attached to the child earlier would keep its hold, so it counts as no. A child that ended returns
    /// true: there is nothing to read, and the launch reports the exit.
    /// </summary>
    internal static async Task<bool> IsClosedOnceRunningAsync(Process child, string backend, CancellationToken ct)
    {
        string name = Path.GetFileName(backend);
        name = name.Length > 15 ? name[..15] : name; // the length the kernel keeps
        var watch = Stopwatch.StartNew();
        while (!child.HasExited)
        {
            if (NameOf(child.Id) == name)
            {
                return (LinuxHardening.IsClosed(child.Id) && !LinuxHardening.IsTraced(child.Id)) || child.HasExited;
            }

            if (watch.Elapsed > StartLimit)
            {
                return false;
            }

            await Task.Delay(5, ct).ConfigureAwait(false);
        }

        return true;
    }

    private static string? NameOf(int pid)
    {
        try
        {
            return File.ReadAllText($"/proc/{pid}/comm").TrimEnd('\n');
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // it has just ended
        }
    }

    private static bool IsElf(string path)
    {
        using FileStream file = File.OpenRead(path);
        Span<byte> start = stackalloc byte[4];
        return file.ReadAtLeast(start, start.Length, throwOnEndOfStream: false) == start.Length && start.SequenceEqual(ElfMagic);
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static string Copy(string program, string folder)
    {
        string copy = Path.Combine(folder, Path.GetFileName(program));
        File.Copy(program, copy);
        File.SetUnixFileMode(copy, UnixFileMode.UserExecute);
        return copy;
    }
}
