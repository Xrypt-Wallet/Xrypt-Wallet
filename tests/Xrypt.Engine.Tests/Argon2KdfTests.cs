using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks the program's own Argon2id and BLAKE2b. A wrong answer would lock people out of their vaults, so it is held
/// to the published vectors, to answers computed with other implementations (libargon2 20190702, the reference C
/// library, and Python's hashlib) and to the NuGet package that every vault up to 1.0.9 was sealed with. The package is
/// a dependency of the tests only.
/// </summary>
public unsafe class Argon2KdfTests
{
    /// <summary>The number of random settings compared with the package.</summary>
    private const int RandomComparisons = 2_000;

    private static byte[] Sequence(int start, int count) => Enumerable.Range(start, count).Select(i => (byte)i).ToArray();

    private static byte[] Derive(byte[] password, byte[] salt, int memoryKib, int passes, int lanes, int tagBytes = 32,
        byte[]? secret = null, byte[]? associatedData = null)
    {
        byte[] tag = new byte[tagBytes];
        Argon2Kdf.DeriveKey(password, salt, memoryKib, passes, lanes, tag, secret, associatedData);
        return tag;
    }

    private static byte[] DeriveWithPackage(byte[] password, byte[] salt, int memoryKib, int passes, int lanes, int tagBytes = 32,
        byte[]? secret = null, byte[]? associatedData = null)
    {
        using var argon2 = new Argon2id(password)
        {
            Salt = salt,
            MemorySize = memoryKib,
            Iterations = passes,
            DegreeOfParallelism = lanes,
            KnownSecret = secret,
            AssociatedData = associatedData,
        };
        return argon2.GetBytes(tagBytes);
    }

    private static byte[] HashOf(ReadOnlySpan<byte> data, int hashBytes)
    {
        byte[] hash = new byte[hashBytes];
        Blake2b.State state;
        Blake2b.Initialize(&state, hashBytes);
        Blake2b.Update(&state, data);
        Blake2b.Finish(&state, hash);
        return hash;
    }

    // BLAKE2b.

    [Fact]
    public void Blake2bMatchesPublishedVectors()
    {
        // RFC 7693, appendix A.
        Assert.Equal("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            Convert.ToHexStringLower(HashOf("abc"u8, 64)));

        // The first and the last unkeyed entry of the test vectors of the BLAKE2 authors (0 and 255 bytes).
        Assert.Equal("786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
            Convert.ToHexStringLower(HashOf([], 64)));
        Assert.Equal("5b21c5fd8868367612474fa2e70e9cfa2201ffeee8fafab5797ad58fefa17c9b5b107da4a3db6320baaf2c8617d5a51df914ae88da3867c2d41f0cc14fa67928",
            Convert.ToHexStringLower(HashOf(Sequence(0, 255), 64)));
    }

    /// <summary>Every hash size and every length up to three blocks, as one SHA-256 over all the hashes. The expected value
    /// comes from Python's hashlib.</summary>
    [Fact]
    public void Blake2bMatchesReferenceForEverySizeAndLength()
    {
        using var all = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (int size = 1; size <= 64; size++)
        {
            for (int length = 0; length <= 384; length++)
            {
                all.AppendData(HashOf(Sequence(size, length), size));
            }
        }

        Assert.Equal("d46c51051e643828a7b769e088d5456a492184c2d8285bed8c6a0da3dd5ba09e", Convert.ToHexStringLower(all.GetHashAndReset()));
    }

    [Fact]
    public void Blake2bGivesTheSameHashHoweverTheInputIsSplit()
    {
        var random = new Random(110);
        byte[] data = new byte[1_100];
        random.NextBytes(data);
        using var package = new HMACBlake2B(512);
        package.Initialize();
        byte[] expected = package.ComputeHash(data);
        for (int round = 0; round < 200; round++)
        {
            Blake2b.State state;
            Blake2b.Initialize(&state, 64);
            for (int at = 0; at < data.Length;)
            {
                int take = Math.Min(random.Next(0, 300), data.Length - at);
                Blake2b.Update(&state, data.AsSpan(at, take));
                at += take;
            }

            byte[] hash = new byte[64];
            Blake2b.Finish(&state, hash);
            Assert.Equal(expected, hash);
        }
    }

    [Fact]
    public void FinishedBlake2bStateIsZero()
    {
        Blake2b.State state;
        Blake2b.Initialize(&state, 32);
        Blake2b.Update(&state, Sequence(1, 200));
        Blake2b.Finish(&state, new byte[32]);
        Assert.True(new ReadOnlySpan<byte>(&state, sizeof(Blake2b.State)).IndexOfAnyExcept((byte)0) < 0);
    }

    // Argon2id.

    /// <summary>RFC 9106, section 5.3.</summary>
    [Fact]
    public void Argon2idMatchesTheRfcVector()
    {
        byte[] tag = Derive(Filled(32, 1), Filled(16, 2), memoryKib: 32, passes: 3, lanes: 4, secret: Filled(8, 3), associatedData: Filled(12, 4));
        Assert.Equal("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", Convert.ToHexStringLower(tag));

        static byte[] Filled(int length, byte value) => Enumerable.Repeat(value, length).ToArray();
    }

    /// <summary>Answers of libargon2 for the edges the package cannot give (an empty password) or that a random draw seldom
    /// meets. The password is the bytes 01, 02 and so on, and the salt A0, A1 and so on.</summary>
    [Theory]
    [InlineData(0, 16, 64, 1, 1, "9691353685d12b9f79ea12944a24ddea133e0458761f27355e1512d7e8fb8833")]
    [InlineData(0, 16, 19_456, 2, 1, "2941a789f88023a3097fe5ac62ea1e17e0a53d146784877287d0c4abb6eb9f59")]
    [InlineData(1, 8, 8, 1, 1, "6213c7e8bbf9eb50c82aa15a5cf135186664e45fc8e3c6c1a5d93f0b2deb6a45")]
    [InlineData(1024, 64, 1000, 3, 3, "181cff900211109b0830f976216745dab8815829938251dcaafc43cbe62ebb0f")]
    [InlineData(127, 16, 513, 4, 5, "a5d95700f1b027d7767950b3d4b6888ec1427d7a376ba32a664519a26f842d0e")]
    [InlineData(128, 16, 512, 1, 64, "4403928f4838d42a972d7ee660053e7cc4867e149344cc7004807c1915bee75d")]
    [InlineData(129, 17, 1023, 2, 7, "b14ecd03")]
    [InlineData(20, 16, 77, 2, 2, "492e385a6bfd399010492150236c1a59dcee16dac2ebbae4a98bdd8aa486d6e2e56fb08afae2a033fd76ab60c0520ba271753b7eb642552a0b02a05f9fdbad41")]
    [InlineData(72, 16, 4096, 3, 4, "dadb7adddabae30df63114b49fee6715635426dca120d6864bc1988b9b94edf34f630a630f2d8b1f14286424fc062c36f11a43676162b28445675f14fc2703ea47")]
    public void Argon2idMatchesTheReferenceLibrary(int passwordBytes, int saltBytes, int memoryKib, int passes, int lanes, string expected)
    {
        byte[] tag = Derive(Sequence(1, passwordBytes), Sequence(0xA0, saltBytes), memoryKib, passes, lanes, expected.Length / 2);
        Assert.Equal(expected, Convert.ToHexStringLower(tag));
    }

    /// <summary>The settings a vault uses and the corners of what <see cref="VaultCipher.Argon2Parameters"/> accepts, through
    /// the call the vault makes. The answers are those of libargon2.</summary>
    [Theory]
    [InlineData(262_144, 4, 4, "86abe4e57c3fa47430b15a6e2581229671e0320b9cf78a2fa917d3ce42726f44")]   // the default
    [InlineData(19_456, 2, 1, "123092941b92f8062e79d4694014887f076538e210099059f1caca090ac7cfa6")]    // the smallest of everything
    [InlineData(19_456, 64, 64, "ac625621552842d6566d30790c8b1ea7395b2e8c9c842f28b5ce2cff9387a988")]  // least memory, most passes and lanes
    [InlineData(131_072, 64, 64, "692b1fa9c3236c2e1afad73a11c9d1bba331e11bf4bedad860b3de392fe68ab6")] // most passes and lanes at the work limit
    [InlineData(1_048_576, 8, 64, "d14b68772dacf95d7f83eb60ff4a9c639d962410b2f39e8ec2dbfe4b20b8b9d0")] // most memory and lanes at the work limit
    [InlineData(1_048_576, 2, 1, "959bd48ee9f559202666eb34f160a7db33e2d7b548acf4ad6055aaab7d8f58e5")] // most memory, one lane
    public void VaultSettingsMatchTheReferenceLibrary(int memoryKib, int passes, int lanes, string expected)
    {
        using var password = new PinnedSecret(Sequence(1, 24));
        using PinnedSecret key = VaultCipher.DeriveKey(password, Sequence(0xA0, 16), new(memoryKib, passes, lanes));
        Assert.Equal(expected, Convert.ToHexStringLower(key.Span));
    }

    /// <summary>The package gives the same keys for the settings vaults were made with, asked side by side.</summary>
    [Theory]
    [InlineData(262_144, 4, 4)]
    [InlineData(19_456, 2, 1)]
    public void VaultSettingsMatchThePackage(int memoryKib, int passes, int lanes)
    {
        for (int i = 0; i < 3; i++)
        {
            byte[] password = RandomNumberGenerator.GetBytes(1 + (i * 40));
            byte[] salt = RandomNumberGenerator.GetBytes(VaultCipher.SaltSizeBytes);
            using var pinned = new PinnedSecret(password);
            using PinnedSecret key = VaultCipher.DeriveKey(pinned, salt, new(memoryKib, passes, lanes));
            Assert.Equal(DeriveWithPackage(password, salt, memoryKib, passes, lanes), key.Span.ToArray());
        }
    }

    /// <summary>Random memory, passes, lanes and lengths against the package. The seed is new on every run and named in a
    /// failure, so the sets differ between runs and a failure can be repeated. The package refuses an empty password,
    /// which the vectors above cover.</summary>
    [Fact]
    public void RandomSettingsMatchThePackage()
    {
        int seed = RandomNumberGenerator.GetInt32(int.MaxValue);
        var random = new Random(seed);
        for (int i = 0; i < RandomComparisons; i++)
        {
            int lanes = random.Next(4) == 0 ? random.Next(1, 65) : random.Next(1, 9);
            int memoryKib = (8 * lanes) + random.Next(random.Next(10) == 0 ? 4_000 : 400);
            int passes = random.Next(1, 6);
            int tagBytes = random.Next(3) == 0 ? random.Next(4, 200) : 32;
            byte[] password = new byte[random.Next(3) == 0 ? random.Next(1, 1_025) : random.Next(1, 65)];
            byte[] salt = new byte[random.Next(2) == 0 ? 16 : random.Next(0, 200)];
            byte[] secret = new byte[random.Next(4) == 0 ? random.Next(1, 65) : 0];
            byte[] associatedData = new byte[random.Next(4) == 0 ? random.Next(1, 200) : 0];
            random.NextBytes(password);
            random.NextBytes(salt);
            random.NextBytes(secret);
            random.NextBytes(associatedData);

            byte[] expected = DeriveWithPackage(password, salt, memoryKib, passes, lanes, tagBytes, secret, associatedData);
            byte[] actual = Derive(password, salt, memoryKib, passes, lanes, tagBytes, secret, associatedData);
            Assert.True(expected.AsSpan().SequenceEqual(actual),
                $"seed {seed}, set {i}: {memoryKib} KiB, {passes} passes, {lanes} lanes, password {password.Length}, salt {salt.Length}, secret {secret.Length}, data {associatedData.Length}, tag {tagBytes}");
        }
    }

    [Theory]
    [InlineData(7, 1, 1, 32)]          // less than 8 blocks for a lane
    [InlineData(31, 1, 4, 32)]
    [InlineData(1_048_577, 1, 1, 32)]  // more than the vault allows
    [InlineData(64, 0, 1, 32)]
    [InlineData(64, 1, 0, 32)]
    [InlineData(64, 1, 1, 3)]
    public void SettingsOutsideTheAlgorithmAreRefused(int memoryKib, int passes, int lanes, int tagBytes)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Derive([1], new byte[16], memoryKib, passes, lanes, tagBytes));
    }

    /// <summary>As with the package, an empty password derives no vault key.</summary>
    [Fact]
    public void EmptyPasswordDerivesNoVaultKey()
    {
        using var empty = new PinnedSecret(0);
        Assert.Throws<ArgumentException>(() => VaultCipher.DeriveKey(empty, new byte[16], new(19_456, 2, 1)));
    }

    // Files of earlier versions, written by the unchanged 1.0.9 with throwaway passwords. A format 1 vault built from the
    // documented layout is in MultiWalletVaultTests; whole vaults are half a megabyte each and are not kept here.

    [Theory]
    [InlineData(MoneroNetwork.Stagenet, "backup text default",
        "58525950545342010101000004000404155ca169a835d7c047191f606019c740f4805153018c4758f575eee295da6e063d1505752cf883f342b19538ac8f244b3cc6658195f305d90fca0e5ff246cb")]
    [InlineData(MoneroNetwork.Mainnet, "backup text fast",
        "58525950545342010001004c000002011245d6f265d356f7e19cabcd13b7612e3e47bb9bf06f54432d1b15db4f86bee5c6a2806ff7bb3650fade52b5962e0066c5fd995430c155979572e78a")]
    public void SeedBackupWrittenBy109Opens(MoneroNetwork network, string text, string file)
    {
        using PinnedSecret password = PinnedSecret.FromPassword("throwaway main 1-0-10".ToCharArray());
        using PinnedSecret? opened = EncryptedSeedBackup.TryOpen(password, Convert.FromHexString(file), out MoneroNetwork named);
        Assert.NotNull(opened);
        Assert.Equal(text, Encoding.UTF8.GetString(opened.Span));
        Assert.Equal(network, named);
    }

    [Fact]
    public void KeptWalletFilePasswordIsTheOneOf109()
    {
        const string Words = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels nabbing oyster " +
                             "pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";
        using CharSecret password = KeptWalletFiles.DeriveFilePassword("throwaway offset \u00E9\u4E2D", Words, MoneroNetwork.Mainnet);
        Assert.Equal("D8D3E370006C169ED79C6A18E898781E571B9F9D581B4FBFDCFD8C66C993F48B", new string(password.Span));
    }

    /// <summary>The package is for these tests. The program itself neither ships nor calls it.</summary>
    [Fact]
    public void TheEngineDoesNotUseThePackage()
    {
        Assert.DoesNotContain(typeof(VaultCipher).Assembly.GetReferencedAssemblies(), a => a.Name!.StartsWith("Konscious", StringComparison.Ordinal));
    }

    // What is left behind.

    /// <summary>Watches one derivation: whether the memory held anything before it was cleared, whether all of it was zero when
    /// it was freed, and how many times it was freed.</summary>
    private sealed class Watch : Argon2Kdf.Hooks
    {
        public int Freed { get; private set; }

        public bool WasUsed { get; private set; }

        public bool WasZero { get; private set; }

        public long Bytes { get; private set; }

        public Watch()
        {
            Clearing = (address, bytes) => WasUsed = new ReadOnlySpan<byte>((void*)address, bytes).IndexOfAnyExcept((byte)0) >= 0;
            Freeing = (address, bytes) =>
            {
                Freed++;
                Bytes = bytes;
                WasZero = new ReadOnlySpan<byte>((void*)address, bytes).IndexOfAnyExcept((byte)0) < 0;
            };
        }

        public void AssertCleared()
        {
            Assert.Equal(1, Freed);
            Assert.True(WasZero, "the working memory should be zero when it is freed");
        }
    }

    private static byte[] DeriveWatched(Watch watch, int lanes = 4, int memoryKib = 4_096, CancellationToken cancel = default)
    {
        byte[] tag = new byte[32];
        try
        {
            Argon2Kdf.DeriveKey(Sequence(1, 24), Sequence(0xA0, 16), memoryKib, 3, lanes, tag, default, default, watch, cancel);
        }
        catch
        {
            Assert.All(tag, b => Assert.Equal(0, b)); // a derivation that did not finish hands out nothing
            throw;
        }

        return tag;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public void WorkingMemoryIsZeroWhenFreed(int lanes)
    {
        var watch = new Watch();
        byte[] tag = DeriveWatched(watch, lanes);
        Assert.Contains(tag, b => b != 0);
        Assert.True(watch.WasUsed);
        Assert.True(watch.Bytes > 4_096 * 1024);
        watch.AssertCleared();
    }

    [Fact]
    public void AllocationFailureThrowsAndLeavesNothing()
    {
        var watch = new Watch { Allocating = () => throw new OutOfMemoryException() };
        Assert.Throws<OutOfMemoryException>(() => DeriveWatched(watch));
        Assert.Equal(0, watch.Freed);
    }

    /// <summary>The system refuses the thread of any lane, the first or the last. The lanes already started end, nothing waits
    /// for the missing one, and the memory is cleared before it is freed.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(7)]
    public void ThreadThatDoesNotStartEndsTheDerivation(int refused)
    {
        for (int round = 0; round < 20; round++)
        {
            var watch = new Watch { StartingLane = lane => { if (lane == refused) { throw new OutOfMemoryException(); } } };
            Assert.Throws<OutOfMemoryException>(() => DeriveWatched(watch, lanes: 8));
            watch.AssertCleared();
        }
    }

    /// <summary>A lane fails part of the way through, on the caller's thread (lane 0) or another.</summary>
    [Theory]
    [InlineData(0, 0, 0)]
    [InlineData(0, 1, 3)]
    [InlineData(1, 2, 0)]
    [InlineData(2, 3, 2)]
    [InlineData(2, 3, 0)]
    public void LaneThatFailsEndsTheDerivation(int pass, int slice, int lane)
    {
        for (int round = 0; round < 20; round++)
        {
            var watch = new Watch { FillingSegment = (p, s, l) => { if ((p, s, l) == (pass, slice, lane)) { throw new InsufficientMemoryException(); } } };
            Assert.Throws<InsufficientMemoryException>(() => DeriveWatched(watch));
            Assert.True(watch.WasUsed);
            watch.AssertCleared();
        }
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(2, 3)]
    public void CancelledDerivationThrowsAndLeavesNothing(int pass, int slice)
    {
        for (int round = 0; round < 20; round++)
        {
            using var cancel = new CancellationTokenSource();
            var watch = new Watch { FillingSegment = (p, s, l) => { if ((p, s, l) == (pass, slice, round % 4)) { cancel.Cancel(); } } };
            var stopped = Assert.ThrowsAny<OperationCanceledException>(() => DeriveWatched(watch, cancel: cancel.Token));
            Assert.Equal(cancel.Token, stopped.CancellationToken); // the caller's own, not the one that stops the lanes
            Assert.True(watch.WasUsed);
            watch.AssertCleared();
        }
    }

    [Fact]
    public void CancelledBeforeItStartsDerivesNothing()
    {
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        var watch = new Watch();
        Assert.ThrowsAny<OperationCanceledException>(() => DeriveWatched(watch, cancel: cancel.Token));
        Assert.Equal(0, watch.Freed);
    }

    /// <summary>A derivation that failed leaves nothing that changes the next one.</summary>
    [Fact]
    public void ParallelDerivationsDoNotMix()
    {
        byte[] expected = DeriveWatched(new Watch());
        Parallel.For(0, 64, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            if (i % 4 == 0)
            {
                Assert.Throws<OutOfMemoryException>(() => DeriveWatched(new Watch { StartingLane = _ => throw new OutOfMemoryException() }));
            }

            Assert.Equal(expected, DeriveWatched(new Watch()));
        });
    }
}
