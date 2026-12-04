using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX1-04: on Linux and macOS a swap flushes the folder after the rename and before the displaced version is
/// overwritten, so a power cut cannot leave the name pointing at noise with the new version only under its
/// temporary name.</summary>
public class OX104FolderSyncTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox104-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void FolderIsSyncedAfterTheRenameAndBeforeTheOverwrite()
    {
        string path = Path.Combine(_dir, "wallets.dat");
        string written = path + ".tmp";
        File.WriteAllText(path, "old version");
        File.WriteAllText(written, "new version");

        var seen = new List<(string Folder, bool Synced, string Live, bool PreviousIntact)>();
        AtomicReplace.FolderSyncedForTesting.Value = (folder, synced) =>
        {
            string previous = AtomicReplace.PreviousPath(path);
            seen.Add((folder, synced, File.ReadAllText(path), File.Exists(previous) && File.ReadAllText(previous) == "old version"));
        };
        try
        {
            AtomicReplace.Replace(written, path);
        }
        finally
        {
            AtomicReplace.FolderSyncedForTesting.Value = null;
        }

        Assert.Equal("new version", File.ReadAllText(path));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
        if (OperatingSystem.IsWindows())
        {
            return; // ReplaceFile; Windows has no call to flush a folder
        }

        (string folder, bool synced, string live, bool previousIntact) = Assert.Single(seen);
        Assert.Equal(Path.GetFullPath(_dir), folder);
        Assert.True(synced);
        Assert.Equal("new version", live); // after the rename
        Assert.True(previousIntact); // before the overwrite
    }
}
