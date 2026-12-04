using System.Runtime.InteropServices;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX1-02: each write of attempts.json overwrites the version it replaces, so earlier versions (a timeline
/// of tries, the record of a destroy) are not left in free space.</summary>
public class OX102AttemptsFileOverwriteTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox102-").FullName;

    private string StatePath => Path.Combine(_dir, "attempts.json");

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

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existing, IntPtr securityAttributes);

    [Fact]
    public void ReplacedVersionIsOverwrittenInPlace()
    {
        var guard = new AttemptLimiter(StatePath);
        guard.ConfigureNowForTesting(Slowdown.Off, 5);
        byte[] earlier = File.ReadAllBytes(StatePath);

        // A second name shows what happens to the blocks of the version the next write replaces.
        string witness = Path.Combine(_dir, "witness.bin");
        Assert.True(OperatingSystem.IsWindows() ? CreateHardLinkW(witness, StatePath, IntPtr.Zero) : link(StatePath, witness) == 0);

        // The witness is itself a second name, which the swap would spare, so the test reports one name.
        AtomicReplace.LinkCountForTesting.Value = _ => 1;
        try
        {
            using PinnedSecret pw = PinnedSecret.FromPassword("a-wrong-password".ToCharArray());
            Assert.Equal(FailOutcome.Wrong, guard.Begin(pw).Attempt!.Failed());
        }
        finally
        {
            AtomicReplace.LinkCountForTesting.Value = null;
        }

        Assert.NotEqual(earlier, File.ReadAllBytes(witness));
        Assert.DoesNotContain("\"failures\"", System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(witness)), StringComparison.Ordinal);
        Assert.False(File.Exists(AtomicReplace.PreviousPath(StatePath)));
        Assert.Equal(1, new AttemptLimiter(StatePath).Failures);
    }
}
