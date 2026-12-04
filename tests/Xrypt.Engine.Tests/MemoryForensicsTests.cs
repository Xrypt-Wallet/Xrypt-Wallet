using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks what a memory capture of the running app would find. Seeds and wallet passwords are serialized and sent
/// through buffers the app owns and zeroes rather than pooled ones returned uncleared, and the session slot key stays
/// sealed in RAM under a key that exists only while the vault is open.
/// </summary>
public class MemoryForensicsTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrtmem_{Guid.NewGuid():N}.dat");
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private const string Seed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";

    public void Dispose()
    {
        try { File.Delete(_path); } catch (IOException) { }
        try { File.Delete(ScanCache.PathFor(_path)); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string mnemonic, string address = "") => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = mnemonic,
        Address = address,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
    };

    private static bool Contains(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle) => haystack.IndexOf(needle) >= 0;

    // Buffers owned by the app.

    [Fact]
    public void SecretBufferZeroesOldArrayOnGrowthAndOnDispose()
    {
        byte[] secret = Encoding.UTF8.GetBytes(Seed);
        var writer = new SensitiveWriter(256);
        writer.Write(secret);
        byte[] first = writer.UnsafeArray;
        writer.Write(new byte[4096]); // forces growth, which replaces the first array
        byte[] second = writer.UnsafeArray;

        Assert.NotSame(first, second);
        Assert.All(first, b => Assert.Equal(0, b));
        Assert.True(Contains(writer.WrittenSpan, secret));

        writer.Dispose();
        Assert.All(second, b => Assert.Equal(0, b));
        Assert.Throws<ObjectDisposedException>(() => writer.GetSpan());
    }

    /// <summary>The request bytes equal a string-built envelope exactly, escapes included. A seed offset with quotes, a
    /// backslash, HTML characters, accents and an emoji has to reach wallet-rpc unchanged, or the same words would
    /// restore a different wallet. Text other than the quote, the backslash and control characters goes as raw UTF-8,
    /// which wallet-rpc decodes as every other Monero wallet does (S3-01).</summary>
    [Fact]
    public void RpcRequestMatchesSerializerEnvelopeByteForByte()
    {
        var @params = new
        {
            filename = "w",
            password = "8F3A",
            seed = Seed,
            restore_height = 1234UL,
            seed_offset = "p\"a\\s<s>&'+`\u00E9\u00DF\u4E2D\U0001F600\t\n end",
            autosave_current = true,
        };
        string old = "{\"jsonrpc\":\"2.0\",\"id\":\"7\",\"method\":\"restore_deterministic_wallet\",\"params\":{\"filename\":\"w\",\"password\":\"8F3A\",\"seed\":\"" + Seed +
            "\",\"restore_height\":1234,\"seed_offset\":\"p\\\"a\\\\s<s>&'+`\u00E9\u00DF\u4E2D\U0001F600\\t\\n end\",\"autosave_current\":true}}";

        using var writer = new SensitiveWriter();
        MoneroRpcClient.WriteRequest(writer, "7", "restore_deterministic_wallet", @params);
        Assert.Equal(Encoding.UTF8.GetBytes(old), writer.WrittenSpan.ToArray());

        using var noParams = new SensitiveWriter();
        MoneroRpcClient.WriteRequest(noParams, "8", "close_wallet", null);
        Assert.Equal("{\"jsonrpc\":\"2.0\",\"id\":\"8\",\"method\":\"close_wallet\"}", Encoding.UTF8.GetString(noParams.WrittenSpan));
    }

    /// <summary>A complete call against a backend that answers a restore with the seed, as wallet-rpc does. The request
    /// arrives with the expected bytes, and the reply, seed included, is read without being kept.</summary>
    [Fact]
    public async Task RpcCallSendsExpectedBytesAndReadsReply()
    {
        using var backend = new OneShotBackend(
            "{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"result\":{\"address\":\"5abc\",\"info\":\"ok\",\"seed\":\"" + Seed + "\",\"was_deprecated\":false}}");
        using var rpc = new MoneroRpcClient(backend.Endpoint);
        await rpc.RestoreDeterministicWalletAsync("w", "8F3A", Seed, 5, "offset+1");

        string body = Encoding.UTF8.GetString(backend.Body!);
        Assert.Equal(
            "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"restore_deterministic_wallet\",\"params\":{\"filename\":\"w\",\"password\":\"8F3A\",\"seed\":\"" + Seed +
            "\",\"restore_height\":5,\"seed_offset\":\"offset+1\",\"autosave_current\":true}}", body);
        Assert.Contains("Content-Type: application/json; charset=utf-8", backend.Head, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RpcErrorNamesMethodButOmitsRequest()
    {
        using var backend = new OneShotBackend("{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"error\":{\"code\":-1,\"message\":\"Electrum-style word list failed verification\"}}");
        using var rpc = new MoneroRpcClient(backend.Endpoint);
        MoneroRpcClient.MoneroRpcException ex = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(
            () => rpc.RestoreDeterministicWalletAsync("w", "8F3A", Seed, 5));

        Assert.Equal(-1, ex.Code);
        Assert.DoesNotContain("tawny", ex.Diagnostics, StringComparison.Ordinal);
        Assert.DoesNotContain("8F3A", ex.Diagnostics, StringComparison.Ordinal);
        Assert.Contains("restore_deterministic_wallet", ex.Diagnostics, StringComparison.Ordinal);
    }

    [Fact]
    public void SlotPayloadSurvivesRoundTripThroughOwnedBuffer()
    {
        WalletProfile profile = WalletProfile.OfOne(Wallet(Seed, "5" + new string('A', 94)));
        profile.Wallets[0].SeedOffset = "caf\u00E9 \"quoted\" + more";
        profile.Wallets[0].Labels["1/0"] = "r\u00E9sum\u00E9 <b>";
        byte[] json = SlotContent.Serialize(profile);
        try
        {
            WalletProfile back = SlotContent.Deserialize(json, out int version);
            Assert.Equal(SlotContent.CurrentVersion, version);
            WalletCredentials w = back.Wallets[0];
            Assert.Equal(Seed, w.Mnemonic);
            Assert.Equal(profile.Wallets[0].SeedOffset, w.SeedOffset);
            Assert.Equal(profile.Wallets[0].Address, w.Address);
            Assert.Equal("r\u00E9sum\u00E9 <b>", w.Labels["1/0"]);
            Assert.Equal(profile.Wallets[0].EphemeralWalletPassword, w.EphemeralWalletPassword);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    [Fact]
    public void LongEscapedSecretLeavesNothingInSharedPools()
    {
        const string marker = "MARKER-SECRET-UNESCAPE-CHECK";
        string longOffset = new string('a', 320) + "\"\\+\n" + marker + "\u00E9\U0001F510" + new string('z', 320);
        WalletProfile profile = WalletProfile.OfOne(Wallet(Seed, "5" + new string('A', 94)));
        profile.Wallets[0].SeedOffset = longOffset;
        byte[] json = SlotContent.Serialize(profile);
        byte[] markerUtf8 = Encoding.UTF8.GetBytes(marker);

        int[] bucketSizes = [256, 512, 1024, 2048, 4096];
        var rentedBytes = new List<byte[]>();
        var rentedChars = new List<char[]>();
        try
        {
            foreach (int size in bucketSizes)
            {
                for (int k = 0; k < 4; k++)
                {
                    byte[] b = System.Buffers.ArrayPool<byte>.Shared.Rent(size);
                    Array.Clear(b);
                    rentedBytes.Add(b);
                    char[] c = System.Buffers.ArrayPool<char>.Shared.Rent(size);
                    Array.Clear(c);
                    rentedChars.Add(c);
                }
            }

            foreach (byte[] b in rentedBytes)
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(b);
            }

            rentedBytes.Clear();
            foreach (char[] c in rentedChars)
            {
                System.Buffers.ArrayPool<char>.Shared.Return(c);
            }

            rentedChars.Clear();

            WalletProfile back = SlotContent.Deserialize(json, out _);
            Assert.Equal(longOffset, back.Wallets[0].SeedOffset);

            foreach (int size in bucketSizes)
            {
                for (int k = 0; k < 4; k++)
                {
                    byte[] b = System.Buffers.ArrayPool<byte>.Shared.Rent(size);
                    rentedBytes.Add(b);
                    Assert.False(Contains(b, markerUtf8));

                    char[] c = System.Buffers.ArrayPool<char>.Shared.Rent(size);
                    rentedChars.Add(c);
                    Assert.False(c.AsSpan().Contains(marker.AsSpan(), StringComparison.Ordinal));
                }
            }
        }
        finally
        {
            foreach (byte[] b in rentedBytes)
            {
                Array.Clear(b);
                System.Buffers.ArrayPool<byte>.Shared.Return(b);
            }

            foreach (char[] c in rentedChars)
            {
                Array.Clear(c);
                System.Buffers.ArrayPool<char>.Shared.Return(c);
            }

            CryptographicOperations.ZeroMemory(json);
        }
    }

    [Fact]
    public void CachedFilesAreReturnedOnPinnedHeap()
    {
        using (var mp = Pw("main-password-123"))
        {
            VaultStore.Create(_path, mp, Wallet(Seed), argon: FastArgon);
        }

        using OpenVault session = VaultStore.Load(_path).OpenSession(Pw("main-password-123"))!;
        WalletCredentials w = session.Profile.ActiveWallet!;
        using (var files = new Money.WalletFiles(Enumerable.Repeat((byte)0xA1, 512).ToArray(), Enumerable.Repeat((byte)0xB2, 1024).ToArray(), "5pin"))
        {
            session.SaveSync([(w, files)]);
        }

        using Money.WalletFiles? read = session.ReadSync(w);
        Assert.NotNull(read);
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(read!.Keys));
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(read.Cache));
    }

    // Encryption in RAM.

    [Fact]
    public void SealedBytesHoldNoPlaintextAndOpenOnlyUnderTheirSeal()
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using var seal = new RamSeal();
        using var other = new RamSeal();
        byte[] sealedBytes = seal.Seal(secret);

        Assert.False(Contains(sealedBytes, secret));
        Assert.False(Contains(sealedBytes, secret.AsSpan(0, 8)));
        using (PinnedSecret back = seal.Unseal(sealedBytes))
        {
            Assert.Equal(secret, back.Span.ToArray());
        }

        // Each seal has its own key, so another session's seal cannot open the data and two seals of the same bytes differ.
        Assert.ThrowsAny<CryptographicException>(() => other.Unseal(sealedBytes));
        Assert.NotEqual(sealedBytes, seal.Seal(secret));

        sealedBytes[^1] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => seal.Unseal(sealedBytes));
    }

    [Fact]
    public void DisposedSealOpensNothing()
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        var seal = new RamSeal();
        byte[] sealedBytes = seal.Seal(secret);
        seal.Dispose();

        Assert.Throws<ObjectDisposedException>(() => seal.Unseal(sealedBytes));
        Assert.Throws<ObjectDisposedException>(() => seal.Seal(secret));
    }

    [Fact]
    public void UnprotectablePoolIsZeroedAndSealEnds()
    {
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using var seal = new RamSeal();
        byte[] sealedBytes = seal.Seal(secret);
        byte[] pool = (byte[])typeof(RamSeal).GetField("_pool", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(seal)!;

        seal.ProtectForTesting = () => throw new CryptographicException("no protection");
        Assert.ThrowsAny<CryptographicException>(() => seal.Unseal(sealedBytes));
        seal.ProtectForTesting = null;

        // Nothing is left in the clear for a later use: the pool is zeros and nothing sealed under it opens.
        Assert.True(pool.AsSpan().IndexOfAnyExcept((byte)0) < 0, "the pool should be zeroed");
        Assert.Throws<ObjectDisposedException>(() => seal.Unseal(sealedBytes));
        Assert.Throws<ObjectDisposedException>(() => seal.Seal(secret));
    }

    /// <summary>The memory of an open session (every field, followed into the seal) never holds the slot key in the
    /// clear, yet the session can save with it, and after the lock nothing can use it.</summary>
    [Fact]
    public void SessionHoldsSlotKeyOnlySealed()
    {
        using (var mp = Pw("main-password-123"))
        {
            VaultStore.Create(_path, mp, Wallet(Seed), argon: FastArgon);
        }

        // The key the password derives for each slot, one of which holds the profile.
        VaultImage file = VaultImage.Deserialize(File.ReadAllBytes(_path));
        var slotKeys = new List<byte[]>();
        for (int slot = 0; slot < 2; slot++)
        {
            using var pw = Pw("main-password-123");
            using PinnedSecret derived = VaultCipher.DeriveKey(pw, file.SlotSalt(slot).ToArray(), file.Argon);
            slotKeys.Add(derived.Span.ToArray());
        }

        OpenVault session;
        using (var pw = Pw("main-password-123"))
        {
            session = VaultStore.Load(_path).OpenSession(pw) ?? throw new Xunit.Sdk.XunitException("did not open");
        }

        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        bool InTheClear(object? o, int depth)
        {
            if (o is null || depth > 4 || !seen.Add(o))
            {
                return false;
            }

            if (o is byte[] bytes)
            {
                return slotKeys.Exists(k => Contains(bytes, k.AsSpan(0, 16)));
            }

            if (o is string || o.GetType().IsPrimitive || o is WalletProfile)
            {
                return false;
            }

            foreach (FieldInfo f in o.GetType().GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public))
            {
                if (!f.FieldType.IsValueType && InTheClear(f.GetValue(o), depth + 1))
                {
                    return true;
                }
            }

            return false;
        }

        Assert.False(InTheClear(session, 0));

        session.Profile.Wallets[0].Name = "Renamed";
        session.Save();
        using (var pw = Pw("main-password-123"))
        using (OpenVault? again = VaultStore.Load(_path).OpenSession(pw))
        {
            Assert.Equal("Renamed", again!.Profile.Wallets[0].Name);
        }

        session.Dispose();
        Assert.Throws<ObjectDisposedException>(() => session.Save());
    }

    // Field coverage of an unopened decoy.

    /// <summary>
    /// A decoy that is never opened fills the same fields as a profile in use. A seed wallet that has opened records its
    /// address, and the create screen seals every seed with its address, so an unopened decoy is not revealed by an
    /// empty "address".
    /// </summary>
    [Fact]
    public void UnopenedDecoyFillsSameFieldsAsUsedProfile()
    {
        // A single-password vault whose wallet has been opened, so its address is recorded.
        using (var mp = Pw("main-password-123"))
        {
            VaultStore.Create(_path, mp, Wallet(Seed), argon: FastArgon);
            using OpenVault used = VaultStore.Load(_path).OpenSession(mp)!;
            used.Profile.Wallets[0].Address = "5" + new string('U', 94);
            used.Save();
        }

        string usedFields = FilledFields(OpenPayload("main-password-123"));
        File.Delete(_path);

        // A vault as the create screen makes it, with both seeds sealed with their address and the decoy never opened.
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(_path, mp, Wallet(Seed, "5" + new string('M', 94)), dp,
                Wallet("decoy words " + Seed, "5" + new string('D', 94)), FastArgon);
        }

        Assert.Equal(usedFields, FilledFields(OpenPayload("duress-password-456")));
        Assert.Equal(usedFields, FilledFields(OpenPayload("main-password-123")));
    }

    private JsonObject OpenPayload(string password)
    {
        VaultImage file = VaultImage.Deserialize(File.ReadAllBytes(_path));
        using var pw = Pw(password);
        var hit = file.TryUnlock(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
        try
        {
            return JsonNode.Parse(Encoding.UTF8.GetString(hit.plaintext.Span))!.AsObject();
        }
        finally
        {
            hit.plaintext.Dispose();
        }
    }

    /// <summary>Lists the fields of the slot's first wallet that hold a value, as opposed to merely existing.</summary>
    private static string FilledFields(JsonObject slot)
    {
        var wallet = slot["wallets"]![0]!.AsObject();
        return string.Join(",", wallet
            .Where(kv => kv.Value switch
            {
                null => false,
                JsonValue v when v.TryGetValue(out string? s) => s.Length > 0,
                JsonObject o => o.Count > 0,
                JsonArray a => a.Count > 0,
                _ => true,
            })
            .Select(kv => kv.Key)
            .Order(StringComparer.Ordinal));
    }

    /// <summary>Serves a single request on loopback, keeping its head and body and answering with <c>json</c>.</summary>
    private sealed class OneShotBackend : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _serve;

        public OneShotBackend(string json)
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
            _serve = Task.Run(() => ServeAsync(json));
        }

        public Uri Endpoint { get; }

        public string Head { get; private set; } = string.Empty;

        public byte[]? Body { get; private set; }

        private async Task ServeAsync(string json)
        {
            using TcpClient client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
            using NetworkStream stream = client.GetStream();
            var raw = new List<byte>();
            byte[] chunk = new byte[8192];
            int headEnd = -1;
            int length = 0;
            while (true)
            {
                int read = await stream.ReadAsync(chunk).ConfigureAwait(false);
                if (read == 0)
                {
                    return;
                }

                raw.AddRange(chunk.AsSpan(0, read).ToArray());
                if (headEnd < 0)
                {
                    string text = Encoding.ASCII.GetString(raw.ToArray());
                    headEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (headEnd >= 0)
                    {
                        Head = text[..headEnd];
                        string line = Head.Split("\r\n").First(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                        length = int.Parse(line["Content-Length:".Length..].Trim(), CultureInfo.InvariantCulture);
                        headEnd += 4;
                    }
                }

                if (headEnd >= 0 && raw.Count - headEnd >= length)
                {
                    break;
                }
            }

            Body = raw.Skip(headEnd).Take(length).ToArray();
            byte[] payload = Encoding.UTF8.GetBytes(json);
            byte[] head = Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture,
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n"));
            await stream.WriteAsync(head).ConfigureAwait(false);
            await stream.WriteAsync(payload).ConfigureAwait(false);
        }

        public void Dispose()
        {
            _listener.Stop();
            try { _serve.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        }
    }
}
