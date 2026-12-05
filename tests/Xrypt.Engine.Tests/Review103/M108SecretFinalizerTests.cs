using System.Runtime.CompilerServices;
using System.Text;
using Xrypt.Engine.Memory;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Runs the tests that look at a buffer before and after a collection apart from every other test: a
/// collection that another test provokes in between would zero the buffer before the first look, and fail the test.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class CollectionTimingCollection
{
    public const string Name = "Collection timing";
}

/// <summary>M1-08: a secret buffer whose Dispose is missed is zeroed when it is collected, and a disposed one is not
/// finalized again.</summary>
[Collection(CollectionTimingCollection.Name)]
public class M108SecretFinalizerTests
{
    // Each helper drops its holder before returning, keeping only the array, so the holder can be collected while the
    // test still sees the bytes it owned.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static byte[] AbandonedPinnedSecret() => new PinnedSecret(Encoding.UTF8.GetBytes("secret-key-bytes")).UnsafeArray;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static char[] AbandonedCharSecret()
    {
        var secret = new CharSecret("secret-passphrase");
        return (char[])typeof(CharSecret).GetField("_chars", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(secret)!;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static byte[] AbandonedWriter()
    {
        var writer = new SensitiveWriter();
        writer.Write(Encoding.UTF8.GetBytes("{\"seed\":\"secret words\"}"));
        return writer.UnsafeArray;
    }

    private static void Collect()
    {
        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
    }

    [Fact]
    public void AbandonedBuffersAreZeroedOnCollection()
    {
        byte[] key = AbandonedPinnedSecret();
        char[] chars = AbandonedCharSecret();
        byte[] json = AbandonedWriter();
        Assert.Contains(key, b => b != 0);
        Assert.Contains(chars, c => c != '\0');
        Assert.Contains(json, b => b != 0);

        Collect();

        Assert.All(key, b => Assert.Equal(0, b));
        Assert.All(chars, c => Assert.Equal('\0', c));
        Assert.All(json, b => Assert.Equal(0, b));
    }

    [Fact]
    public void DisposedBuffersStayDisposable()
    {
        var secret = new PinnedSecret(16);
        secret.Dispose();
        secret.Dispose();
        var chars = new CharSecret("abc");
        chars.Dispose();
        var writer = new SensitiveWriter();
        writer.Dispose();
        Collect();
        Assert.True(chars.IsDisposed);
    }
}
