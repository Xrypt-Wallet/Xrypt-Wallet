using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>C7: a lock file that cannot be opened in a data folder that can be written counts as held, so a second
/// copy never runs there unlocked. A read-only lock file is made writable and taken, and a folder this account cannot
/// write at all, which holds nothing it could change, still starts without a lock.</summary>
public class C7LockFileTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-c7-").FullName;

    private string LockPath => Path.Combine(_dir, InstanceLock.FileName);

    public void Dispose()
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(_dir, RestrictedFiles.OwnerDirectory);
            }

            Directory.Delete(_dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void ReadOnlyLockFileIsTaken()
    {
        File.WriteAllText(LockPath, string.Empty);
        File.SetAttributes(LockPath, FileAttributes.ReadOnly);

        Assert.True(InstanceLock.TryTake(_dir, out FileStream? held, out bool isRefused));

        Assert.NotNull(held);
        Assert.False(isRefused);
        held!.Dispose();
    }

    [Fact]
    public void LockFileThatCannotBeOpenedCountsAsHeld()
    {
        Directory.CreateDirectory(LockPath); // a name that cannot be opened as a file

        Assert.False(InstanceLock.TryTake(_dir, out FileStream? held, out bool isRefused));

        Assert.Null(held);
        Assert.True(isRefused);
        Assert.Empty(Directory.GetFiles(_dir)); // the write probe is gone
    }

    [Fact]
    public void FolderThisAccountCannotWriteStartsWithoutALock()
    {
        if (OperatingSystem.IsWindows() || Rpc.SessionSweeper.EffectiveUid() == 0)
        {
            return; // a read-only folder is a Unix mode, and root writes anyway
        }

        File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);

        Assert.True(InstanceLock.TryTake(_dir, out FileStream? held, out bool isRefused));

        Assert.Null(held);
        Assert.False(isRefused);
    }
}
