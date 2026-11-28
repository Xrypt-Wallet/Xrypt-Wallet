using System.Globalization;
using System.Security.Cryptography;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a derived slot key leaves no copy in process memory outside the managed heap. The Argon2 library
/// keeps the derived key in working memory it never clears, and a compacting collection does not overwrite freed
/// memory, so each derivation has to end by returning that memory to the system. The test runs on Linux only,
/// where it reads its own memory through /proc/self/mem.
/// </summary>
public class KeyDerivationMemoryTests
{
    [Fact]
    public async Task DerivedKeyLeavesNoCopyInFreedMemory()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        byte[] mask = RandomNumberGenerator.GetBytes(VaultCipher.KeySizeBytes);
        byte[] masked = await Task.Run(() => DeriveMasked(mask)); // a pool thread, as in the app
        Assert.Empty(CopiesInMemory(masked, mask));
    }

    /// <summary>Derives a key with the app's settings and returns it masked only, so the test never holds a clear
    /// copy. Disposing the derived buffer zeroes it.</summary>
    private static byte[] DeriveMasked(byte[] mask)
    {
        using PinnedSecret password = PinnedSecret.FromPassword(Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToCharArray());
        byte[] masked = new byte[mask.Length];
        using PinnedSecret key = VaultCipher.DeriveKey(password, VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes), VaultCipher.Argon2Parameters.Default);
        for (int i = 0; i < masked.Length; i++)
        {
            masked[i] = (byte)(key.Span[i] ^ mask[i]);
        }

        return masked;
    }

    /// <summary>Lists the places in this process's readable, non-file mappings that hold the unmasked key.</summary>
    private static List<string> CopiesInMemory(byte[] masked, byte[] mask)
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
