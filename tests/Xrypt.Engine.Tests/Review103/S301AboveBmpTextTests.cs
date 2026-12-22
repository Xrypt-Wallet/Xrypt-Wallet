using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S3-01: the epee JSON parser of every released monero-wallet-rpc decodes each \u escape on its own, so a character
/// above U+FFFF sent as an escaped surrogate pair arrives as two 3-byte sequences instead of its UTF-8 form. Text now
/// goes as raw UTF-8, which every wallet-rpc copies unchanged, except a seed offset, which keeps the bytes Xrypt 1.0.2
/// produced so stored wallets open to the same wallet; new passphrases and imported offsets with such a character are
/// refused.
/// </summary>
public sealed class S301AboveBmpTextTests
{
    private const string Seed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                "jaded orchid oxygen umpire nephew vegan tusks lettuce vipers excess ensign eclipse";

    private const string Emoji = "\U0001F600";

    /// <summary>Decodes a JSON string value the way epee's parser (parserse_base_utils.cpp) does: raw bytes are copied,
    /// and each \u escape becomes the UTF-8 form of that one unit, a surrogate included.</summary>
    private static byte[] EpeeDecode(ReadOnlySpan<byte> quoted)
    {
        Assert.Equal((byte)'"', quoted[0]);
        Assert.Equal((byte)'"', quoted[^1]);
        var output = new List<byte>();
        ReadOnlySpan<byte> s = quoted[1..^1];
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] != '\\')
            {
                output.Add(s[i]);
                continue;
            }

            char e = (char)s[++i];
            switch (e)
            {
                case 'u':
                    int unit = int.Parse(Encoding.ASCII.GetString(s.Slice(i + 1, 4)), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    i += 4;
                    if (unit < 0x80)
                    {
                        output.Add((byte)unit);
                    }
                    else if (unit < 0x800)
                    {
                        output.Add((byte)(0xC0 | (unit >> 6)));
                        output.Add((byte)(0x80 | (unit & 0x3F)));
                    }
                    else
                    {
                        output.Add((byte)(0xE0 | (unit >> 12)));
                        output.Add((byte)(0x80 | ((unit >> 6) & 0x3F)));
                        output.Add((byte)(0x80 | (unit & 0x3F)));
                    }

                    break;
                case 'n': output.Add((byte)'\n'); break;
                case 't': output.Add((byte)'\t'); break;
                case 'r': output.Add((byte)'\r'); break;
                case 'b': output.Add((byte)'\b'); break;
                case 'f': output.Add((byte)'\f'); break;
                default: output.Add((byte)e); break;
            }
        }

        return output.ToArray();
    }

    /// <summary>The bytes wallet-rpc received for <paramref name="text"/> from Xrypt 1.0.2, which escaped it with
    /// JavaScriptEncoder.Default.</summary>
    private static byte[] EarlierBytes(string text)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Encoder = JavaScriptEncoder.Default }))
        {
            writer.WriteStringValue(text);
        }

        return EpeeDecode(stream.ToArray());
    }

    private static byte[] ValueBytes(byte[] request, string property)
    {
        byte[] key = Encoding.ASCII.GetBytes("\"" + property + "\":\"");
        int start = request.AsSpan().IndexOf(key) + key.Length - 1;
        Assert.True(start >= key.Length - 1);
        int end = start + 1;
        while (request[end] != '"' || request[end - 1] == '\\')
        {
            end++;
        }

        return request[start..(end + 1)];
    }

    public static TheoryData<string> Offsets => new()
    {
        "plain",
        "p\"a\\s<s>&'+`\u00E9\u00DF\u4E2D\t\n end",
        "plum" + Emoji + "harbor",
        Emoji + Emoji + "\u00E9" + "\U00010348",
    };

    [Theory]
    [MemberData(nameof(Offsets))]
    public async Task SeedOffsetReachesWalletRpcAsTheEarlierVersionSentIt(string offset)
    {
        byte[] stored = await CaptureAsync(rpc => rpc.RestoreDeterministicWalletAsync("w", "8F3A", Seed, 5, offset));
        Assert.Equal(EarlierBytes(offset), EpeeDecode(ValueBytes(stored, "seed_offset")));

        using var password = new CharSecret("8F3A");
        using var typed = new CharSecret(offset);
        byte[] secure = await CaptureAsync(rpc => rpc.RestoreDeterministicWalletAsync("w", password, Seed, 5, typed));
        Assert.Equal(stored, secure);
    }

    [Fact]
    public async Task OtherTextGoesAsRawUtf8()
    {
        string message = "hi " + Emoji + " caf\u00E9 \"q\"";
        byte[] request = await CaptureAsync(rpc => rpc.SignAsync(message));
        byte[] value = ValueBytes(request, "data");

        // Exactly what any other wallet sends: the UTF-8 bytes of the text, with the quotes escaped.
        Assert.Equal(Encoding.UTF8.GetBytes("\"hi " + Emoji + " caf\u00E9 \\\"q\\\"\""), value);
        Assert.Equal(Encoding.UTF8.GetBytes(message), EpeeDecode(value));
        Assert.NotEqual(EarlierBytes(message), EpeeDecode(value));

        byte[] verify = await CaptureAsync(rpc => rpc.VerifyAsync(message, "4addr", "SigV2x"));
        Assert.Equal(Encoding.UTF8.GetBytes(message), EpeeDecode(ValueBytes(verify, "data")));
    }

    [Fact]
    public void BmpTextIsTheSameInBothForms()
    {
        const string text = "p\"a\\s<s>&'+`\u00E9\u00DF\u4E2D\u0001\u007F\t\n end";
        Assert.Equal(EarlierBytes(text), EpeeDecode(Write(text, earlier: false)));
        Assert.Equal(EarlierBytes(text), EpeeDecode(Write(text, earlier: true)));
    }

    [Fact]
    public void BrokenCharacterIsRefused()
    {
        Assert.Throws<InvalidOperationException>(() => Write("a\uD83D", earlier: false));
        Assert.Throws<InvalidOperationException>(() => Write("\uDE00b", earlier: true));
    }

    [Fact]
    public void NewPassphrasesAndImportedOffsetsAboveBmpAreRefused()
    {
        Assert.NotNull(PassphrasePolicy.PassphraseProblem("plum" + Emoji + "harbor", "plum" + Emoji + "harbor"));
        Assert.NotNull(PassphrasePolicy.PassphraseProblem(("plum" + Emoji).AsSpan(), ("plum" + Emoji).AsSpan()));
        Assert.NotNull(PassphrasePolicy.ImportOffsetProblem(Emoji));
        Assert.Null(PassphrasePolicy.PassphraseProblem("caf\u00E9 \u4E2D", "caf\u00E9 \u4E2D"));
        Assert.Null(PassphrasePolicy.ImportOffsetProblem("caf\u00E9 \u4E2D +"));
        Assert.Null(PassphrasePolicy.ImportOffsetProblem(null));
    }

    /// <summary>Against a real monero-wallet-rpc (XRYPT_WALLET_RPC), a stored offset with an emoji still restores the
    /// wallet Xrypt 1.0.2 restored, and raw UTF-8 (what other wallets send) gives another one, which is why new
    /// offsets of that kind are refused.</summary>
    [Fact]
    public async Task RealWalletRpcRestoresTheSameWalletAsBefore()
    {
        string? binary = Environment.GetEnvironmentVariable("XRYPT_WALLET_RPC");
        if (string.IsNullOrEmpty(binary) || !File.Exists(binary))
        {
            return;
        }

        await using var backend = new MoneroProcessManager(binary);
        using MoneroRpcClient rpc = await backend.StartServerAsync(MoneroNetwork.Stagenet, "http://127.0.0.1:1");
        backend.EnsureBackendIsOurs();
        await rpc.CreateWalletAsync("gen", "x");
        string mnemonic = (await rpc.QueryKeyAsync("mnemonic")).Key;
        await rpc.CloseWalletAsync();

        string offset = "pass" + Emoji;
        async Task<string> AddressAsync(string name, Func<Task> restore)
        {
            await restore();
            string address = (await rpc.GetAddressAsync(0)).Address;
            await rpc.CloseWalletAsync();
            return address;
        }

        string now = await AddressAsync("a", () => rpc.RestoreDeterministicWalletAsync("a", "x", mnemonic, 0, offset));
        using JsonDocument escaped = JsonDocument.Parse(JsonSerializer.Serialize(offset)); // the 1.0.2 escaped pair
        string earlier = await AddressAsync("b", () => rpc.CallAsync<JsonElement>("restore_deterministic_wallet", new
        {
            filename = "b", password = "x", seed = mnemonic, restore_height = 0, seed_offset = escaped.RootElement, autosave_current = true,
        }));
        string utf8 = await AddressAsync("c", () => rpc.CallAsync<JsonElement>("restore_deterministic_wallet", new
        {
            filename = "c", password = "x", seed = mnemonic, restore_height = 0, seed_offset = offset, autosave_current = true,
        }));

        Assert.Equal(earlier, now);
        Assert.NotEqual(utf8, now);
    }

    private static byte[] Write(string text, bool earlier)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            SensitiveJson.WriteRpcString(writer, text, earlier);
        }

        return stream.ToArray();
    }

    /// <summary>Runs one call against a listener that records the request body and answers with an empty result. The address
    /// check that comes before some calls is answered and not recorded.</summary>
    private static async Task<byte[]> CaptureAsync(Func<MoneroRpcClient, Task> call)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var rpc = new MoneroRpcClient(new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}"));
        Task<byte[]> serve = Task.Run(async () =>
        {
            byte[] request;
            do
            {
                request = await ServeOneAsync(listener);
            }
            while (Encoding.UTF8.GetString(request).Contains("\"validate_address\"", StringComparison.Ordinal));

            return request;
        });

        await call(rpc);
        return await serve;

        static async Task<byte[]> ServeOneAsync(TcpListener listener)
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            NetworkStream stream = client.GetStream();
            var head = new List<byte>();
            var one = new byte[1];
            while (!(head.Count >= 4 && head[^4] == '\r' && head[^3] == '\n' && head[^2] == '\r' && head[^1] == '\n'))
            {
                Assert.Equal(1, await stream.ReadAsync(one));
                head.Add(one[0]);
            }

            int length = 0;
            foreach (string line in Encoding.ASCII.GetString(head.ToArray()).Split("\r\n"))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    length = int.Parse(line["Content-Length:".Length..].Trim(), CultureInfo.InvariantCulture);
                }
            }

            byte[] body = new byte[length];
            await stream.ReadExactlyAsync(body);
            const string reply = "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"signature\":\"s\",\"good\":true,\"valid\":true}}";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {reply.Length}\r\nConnection: close\r\n\r\n{reply}"));
            return body;
        }
    }
}
