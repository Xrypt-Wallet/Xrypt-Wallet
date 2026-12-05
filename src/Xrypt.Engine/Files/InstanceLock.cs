namespace Xrypt.Engine.Files;

/// <summary>
/// Keeps a second copy of the program off the same data folder, whatever logon or Unix session it starts in. Two
/// copies would each write their own profile over the other's (a payment record or a subaddress count lost for
/// good) and overwrite each other's wrong-password count. A named mutex cannot rule that out: .NET scopes a
/// <c>Local\</c> name to one logon session on Windows and to one session id on Linux and macOS, and a
/// <c>Global\</c> name can be created first by another account. The lock is instead an empty owner-only file in
/// the data folder, held open without sharing for the life of the process. Windows refuses every other open of it,
/// and .NET on Linux and macOS holds an exclusive <c>flock</c> on it, which the system drops when the process ends.
/// </summary>
public static class InstanceLock
{
    /// <summary>The name of the lock file in the data folder.</summary>
    public const string FileName = "instance.lock";

    /// <summary>The number of tries before the lock counts as held, since <see cref="IsHeld"/> in another process
    /// (a second launch, the browser host) holds it for a moment.</summary>
    private const int Attempts = 5;

    private static readonly TimeSpan RetryPause = TimeSpan.FromMilliseconds(100);

    /// <summary>
    /// Takes the lock for <paramref name="dataDirectory"/>. Returns false when another process holds it. Returns
    /// true otherwise, with <paramref name="held"/> the open file to keep until exit, or null when the file could not
    /// be created at all (a folder this account cannot write), in which case nothing is locked.
    /// </summary>
    public static bool TryTake(string dataDirectory, out FileStream? held) => TryTake(dataDirectory, out held, out _);

    /// <inheritdoc cref="TryTake(string, out FileStream?)"/>
    /// <param name="dataDirectory">The data folder.</param>
    /// <param name="held">The open lock file to keep until exit, or null.</param>
    /// <param name="isLockFileRefused">Set when false is returned because the lock file itself cannot be opened
    /// (another account's file, an access list of its own) while the folder can be written. Running unlocked there
    /// would let two copies write the same vault, so the lock counts as held; the caller says why.</param>
    public static bool TryTake(string dataDirectory, out FileStream? held, out bool isLockFileRefused)
    {
        ArgumentException.ThrowIfNullOrEmpty(dataDirectory);
        string path = Path.Combine(dataDirectory, FileName);
        isLockFileRefused = false;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                held = RestrictedFiles.OpenWrite(path, FileMode.OpenOrCreate);
                return true;
            }
            catch (UnauthorizedAccessException) when (attempt < Attempts && ClearReadOnly(path))
            {
                // A read-only lock file (left by a restore or a sync tool) was made writable, and the open is tried again.
            }
            catch (UnauthorizedAccessException)
            {
                held = null;

                // A folder this account cannot write holds no vault that this copy could change, so nothing needs a lock.
                // A folder it can write, with a lock file it cannot open, counts as held: running there unlocked would
                // let two copies write the same vault.
                isLockFileRefused = CanWrite(dataDirectory);
                return !isLockFileRefused;
            }
            catch (IOException) when (attempt < Attempts)
            {
                Thread.Sleep(RetryPause);
            }
            catch (IOException)
            {
                held = null;
                return false; // held by another copy, or a file that cannot be opened, which is treated the same
            }
        }
    }

    /// <summary>Clears the read-only attribute of an existing lock file and returns whether there was one to clear.</summary>
    private static bool ClearReadOnly(string path)
    {
        try
        {
            FileAttributes attributes = File.GetAttributes(path);
            if (!attributes.HasFlag(FileAttributes.ReadOnly) || attributes.HasFlag(FileAttributes.Directory))
            {
                return false;
            }

            File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Returns whether this account can create a file in <paramref name="directory"/>, by creating and
    /// deleting an empty one. Only a refused access counts as no: any other failure leaves the folder possibly
    /// writable, so the lock still counts as held.</summary>
    private static bool CanWrite(string directory)
    {
        string probe = Path.Combine(directory, ".instance-probe-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (RestrictedFiles.OpenWrite(probe, FileMode.CreateNew))
            {
            }
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (Exception)
        {
            return true; // any other failure leaves the folder possibly writable, so the lock stays required
        }

        try
        {
            File.Delete(probe);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An empty file left behind holds nothing.
        }

        return true;
    }

    /// <summary>Returns true when a process holds the lock for <paramref name="dataDirectory"/>. The check opens the
    /// file for reading for a moment and never creates it.</summary>
    public static bool IsHeld(string dataDirectory)
    {
        ArgumentException.ThrowIfNullOrEmpty(dataDirectory);
        string path = Path.Combine(dataDirectory, FileName);
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            using var probe = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return false;
        }
        catch (IOException)
        {
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}
