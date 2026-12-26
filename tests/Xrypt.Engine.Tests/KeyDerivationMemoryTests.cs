using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a key derivation leaves neither the password, nor the key, nor the last block the key is hashed from in the
/// memory of the process. The derivation is called without the collection that <see cref="VaultCipher.DeriveKey"/> ends
/// with, so it is the clearing that is tested and not the return of memory to the system. The memory test runs on Linux
/// only, where it reads its own memory through /proc/self/mem.
/// </summary>
public class KeyDerivationMemoryTests
{
    private const int NeedleBytes = 32;

    /// <summary>What to look for, masked, so that the test itself never holds a clear copy.</summary>
    private sealed class Needles
    {
        public byte[] Mask { get; } = RandomNumberGenerator.GetBytes(NeedleBytes);

        public byte[] Password { get; } = RandomNumberGenerator.GetBytes(NeedleBytes); // a random masked password is a random password

        public byte[] Key { get; } = new byte[NeedleBytes];

        public byte[] LastBlock { get; } = new byte[NeedleBytes];
    }

    /// <summary>The system takes back a large allocation when it is freed, cleared or not. A small one stays in the process
    /// for the next use, so that is where a derivation that did not clear its memory shows.</summary>
    [Theory]
    [InlineData(64, 1)]
    [InlineData(64, 4)]
    [InlineData(262_144, 4)]
    public async Task DerivationLeavesNoCopyInMemory(int memoryKib, int lanes)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var needles = new Needles();
        await Task.Run(() => Derive(needles, memoryKib, lanes)); // a pool thread, as in the app
        Assert.Contains(needles.LastBlock, b => b != 0);
        Assert.Empty(CopiesInMemory(needles.Password, needles.Mask));
        Assert.Empty(CopiesInMemory(needles.Key, needles.Mask));
        Assert.Empty(CopiesInMemory(needles.LastBlock, needles.Mask));
    }

    /// <summary>Words of the blocks can end up on the stack of a lane's thread, and the system hands that stack to the next
    /// thread as it is. A scan from another process found one word for each lane before the lanes cleared their stacks.
    /// Which word it is depends on the compiler, so this test has every lane leave a mark there instead.</summary>
    [Fact]
    public async Task LanesClearTheirStacks()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        byte[] mask = RandomNumberGenerator.GetBytes(sizeof(ulong)), marked = RandomNumberGenerator.GetBytes(sizeof(ulong));
        await Task.Run(() =>
        {
            var hooks = new Argon2Kdf.Hooks { FillingSegment = (pass, slice, _) => { if ((pass, slice) == (1, 3)) { MarkStack(marked, mask); } } };
            Argon2Kdf.DeriveKey(new byte[NeedleBytes], new byte[VaultCipher.SaltSizeBytes], 1_024, 2, 4, new byte[NeedleBytes], default, default, hooks);
        });
        Assert.Empty(CopiesInMemory(marked, mask));
    }

    /// <summary>Fills 4 KiB of the stack with the unmasked mark and leaves it there.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void MarkStack(byte[] marked, byte[] mask)
    {
        Span<ulong> stack = stackalloc ulong[512];
        stack.Fill(BitConverter.ToUInt64(marked) ^ BitConverter.ToUInt64(mask));
    }

    /// <summary>The scan finds a copy when there is one, or the test above would prove nothing.</summary>
    [Fact]
    public void ScanFindsACopyThatIsThere()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var needles = new Needles();
        using var copy = new PinnedSecret(NeedleBytes);
        Unmask(needles.Password, needles.Mask, copy.Span);
        Assert.NotEmpty(CopiesInMemory(needles.Password, needles.Mask));
    }

    /// <summary>A derivation still ends with a full collection, for text typed before it (see
    /// <see cref="VaultCipher.DeriveKey"/>). Nothing in a derivation would cause one otherwise.</summary>
    [Fact]
    public void DerivationEndsWithAFullCollection()
    {
        using PinnedSecret password = PinnedSecret.FromPassword("throwaway".ToCharArray());
        int before = GC.CollectionCount(GC.MaxGeneration);
        using PinnedSecret key = VaultCipher.DeriveKey(password, new byte[VaultCipher.SaltSizeBytes], new(19_456, 2, 1));
        Assert.True(GC.CollectionCount(GC.MaxGeneration) > before);
    }

    private static void Unmask(byte[] masked, byte[] mask, Span<byte> clear)
    {
        for (int i = 0; i < masked.Length; i++)
        {
            clear[i] = (byte)(masked[i] ^ mask[i]);
        }
    }

    /// <summary>Derives a key and keeps it, and the block it was hashed from, masked only.</summary>
    private static unsafe void Derive(Needles needles, int memoryKib, int lanes)
    {
        using var password = new PinnedSecret(NeedleBytes);
        Unmask(needles.Password, needles.Mask, password.Span);
        using var key = new PinnedSecret(NeedleBytes);
        var hooks = new Argon2Kdf.Hooks
        {
            // The blocks end the memory, lane after lane. The last block of the first lane is the one the key comes from.
            Clearing = (address, bytes) => Mask(new ReadOnlySpan<byte>((byte*)address + bytes - (memoryKib * 1024L) + ((memoryKib / lanes * 1024L) - 1024), NeedleBytes), needles.Mask, needles.LastBlock),
        };
        Argon2Kdf.DeriveKey(password.Span, new byte[VaultCipher.SaltSizeBytes], memoryKib, 4, lanes, key.Span, default, default, hooks);
        Mask(key.Span, needles.Mask, needles.Key);
    }

    private static void Mask(ReadOnlySpan<byte> clear, byte[] mask, byte[] masked)
    {
        for (int i = 0; i < masked.Length; i++)
        {
            masked[i] = (byte)(clear[i] ^ mask[i]);
        }
    }

    /// <summary>Lists the places in this process's readable, non-file mappings that hold the unmasked bytes.</summary>
    internal static List<string> CopiesInMemory(byte[] masked, byte[] mask)
    {
        var copies = new List<string>();
        byte[] chunk = GC.AllocateArray<byte>(1 << 20, pinned: true);
        using var memory = new FileStream("/proc/self/mem", FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1);
        foreach (string line in File.ReadAllLines("/proc/self/maps"))
        {
            string[] field = line.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries);
            string name = field.Length > 5 ? field[5].Trim() : string.Empty;
            if (!field[1].StartsWith('r') || (name.StartsWith('/') && !name.Contains("memfd", StringComparison.Ordinal)))
            {
                continue;
            }

            string[] range = field[0].Split('-');
            long start = (long)ulong.Parse(range[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            long end = (long)ulong.Parse(range[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            for (long at = start; at < end; at += chunk.Length)
            {
                int read;
                try
                {
                    memory.Seek(at, SeekOrigin.Begin);
                    read = memory.Read(chunk, 0, (int)Math.Min(chunk.Length, end - at));
                }
                catch (IOException)
                {
                    break; // the mapping is unreadable or disappeared in the meantime
                }

                for (int i = 0; i + masked.Length <= read; i++)
                {
                    int k = 0;
                    while (k < masked.Length && chunk[i + k] == (byte)(masked[k] ^ mask[k]))
                    {
                        k++;
                    }

                    if (k == masked.Length)
                    {
                        copies.Add($"{at + i:x} in {line}");
                    }
                }

                Array.Clear(chunk);
            }
        }

        return copies;
    }
}
