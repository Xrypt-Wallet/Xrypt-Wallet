using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that secrets avoid the runtime's shared pools, which return buffers without clearing them and so
/// would let a seed outlive the lock. JSON string escaping and string interpolation both write into a pooled
/// char[], so a seed passphrase that needs escaping and the sync cache fingerprint of a wallet have to use memory
/// the app owns.
/// </summary>
public class PooledBufferTests
{
    private const string Seed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";

    /// <summary>
    /// Returns whether <paramref name="work"/> leaves <paramref name="fragment"/> in a char[] of the shared pool.
    /// The thread's cached array of each size is rented first, so the array <paramref name="work"/> returns is the
    /// one the pool hands out next.
    /// </summary>
    private static bool LeavesInPool(Action work, string fragment)
    {
        int[] sizes = [256, 512, 1024, 2048];
        char[][] held = sizes.Select(size => ArrayPool<char>.Shared.Rent(size)).ToArray();
        try
        {
            work();
            bool found = false;
            foreach (int size in sizes)
            {
                char[] next = ArrayPool<char>.Shared.Rent(size);
                found |= next.AsSpan().IndexOf(fragment.AsSpan()) >= 0;
                ArrayPool<char>.Shared.Return(next, clearArray: true);
            }

            return found;
        }
        finally
        {
            foreach (char[] array in held)
            {
                ArrayPool<char>.Shared.Return(array, clearArray: true);
            }
        }
    }

    private static string WriterOutput(Action<Utf8JsonWriter> write)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            write(writer);
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    [Fact]
    public void EscapingMatchesUtf8JsonWriterExactly()
    {
        var random = new Random(7);
        var samples = new List<string>
        {
            "p\"a\\s<s>&'+`\u00E9\u00DF\u4E2D\U0001F600\t\n end", "offset+1", "\u007f\u0000\u001f\b\f\r", "a\uD800b", "\uDC00x",
            "\U0001F600", "/", "plain words", string.Empty, Seed,
        };
        for (int i = 0; i < 3000; i++)
        {
            var text = new StringBuilder();
            int length = random.Next(0, 60);
            for (int j = 0; j < length; j++)
            {
                text.Append(random.Next(5) switch
                {
                    0 => (char)random.Next(0, 0x80),
                    1 => (char)random.Next(0x80, 0x800),
                    2 => (char)random.Next(0xD800, 0xE000),
                    3 => (char)random.Next(0xE000, 0x10000),
                    _ => (char)random.Next(0x20, 0x7F),
                });
            }

            samples.Add(text.ToString());
        }

        foreach (string sample in samples)
        {
            Assert.Equal(WriterOutput(w => w.WriteStringValue(sample)), WriterOutput(w => SensitiveJson.WriteString(w, sample)));
        }

        // Also inside an object through the serializer, which is how slots and RPC requests use it.
        var withConverter = new JsonSerializerOptions { Converters = { new SensitiveJson.StringConverter() } };
        var value = new { seed_offset = "caf\u00E9 \"+\" pass", label = "plain", list = new[] { "a+b", "c" } };
        Assert.Equal(JsonSerializer.Serialize(value), WriterOutput(w => JsonSerializer.Serialize(w, value, withConverter)));
    }

    [Fact]
    public void EscapedSecretLeavesNothingInSharedPool()
    {
        // A long value that needs escaping from its first character, which sends the writer's own escaping
        // through the pool.
        const string Tail = "unique-passphrase-tail-7f3a";
        string passphrase = "+" + new string('k', 40) + Tail;

        Assert.True(LeavesInPool(() => WriterOutput(w => w.WriteStringValue(passphrase)), Tail),
            "the check does not see the pooled buffer of the writer");

        string written = string.Empty;
        Assert.False(LeavesInPool(() => written = WriterOutput(w => SensitiveJson.WriteString(w, passphrase)), Tail));
        Assert.StartsWith("\"\\u002Bkkkk", written, StringComparison.Ordinal);
    }

    [Fact]
    public void FingerprintKeepsItsValueAndLeavesNoSeedInSharedPool()
    {
        using var keys = new ScanCache.RegionKeys(RandomNumberGenerator.GetBytes(32));
        var seed = new WalletCredentials
        {
            Network = MoneroNetwork.Stagenet,
            Mnemonic = "  " + Seed + "\n",
            SeedOffset = "caf\u00E9 + more",
            EphemeralWalletPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)),
        };
        var fromKeys = new WalletCredentials
        {
            Kind = WalletKind.Keys,
            Network = MoneroNetwork.Mainnet,
            Address = " 4" + new string('A', 94),
            ViewKey = new string('b', 64) + " ",
            SpendKey = new string('c', 64),
            EphemeralWalletPassword = "ABCDEF",
        };
        var watch = new WalletCredentials { Kind = WalletKind.ViewOnly, Address = "4" + new string('Z', 94), ViewKey = new string('d', 64) };

        // The reference value, which stored cache entries carry: the HMAC of all lines as one UTF-8 string.
        static byte[] Before(ScanCache.RegionKeys k, WalletCredentials w) => HMACSHA256.HashData(k.Fingerprint.Span, Encoding.UTF8.GetBytes(
            w.Kind == WalletKind.Seed
                ? "seed\n" + w.Network + "\n" + w.Mnemonic.Trim() + "\n" + w.SeedOffset + "\n" + w.EphemeralWalletPassword
                : w.Kind + "\n" + w.Network + "\n" + w.Address.Trim() + "\n" + w.ViewKey.Trim() + "\n" + w.SpendKey.Trim() + "\n" + w.EphemeralWalletPassword));

        foreach (WalletCredentials wallet in new[] { seed, fromKeys, watch })
        {
            Assert.Equal(Before(keys, wallet), ScanCache.Fingerprint(keys, wallet));
        }

        // An interpolated string of the same lines does leave the seed in the pool, which shows the check works.
        Assert.True(LeavesInPool(() => _ = $"seed\n{seed.Network}\n{seed.Mnemonic.Trim()}\n{seed.SeedOffset}\n{seed.EphemeralWalletPassword}",
            "vowels nabbing oyster"), "the check does not see the pooled buffer of an interpolated string");
        Assert.False(LeavesInPool(() => ScanCache.Fingerprint(keys, seed), "vowels nabbing oyster"));
    }
}
