using System.Text.Json;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Reads the integration settings from environment variables. When the binary or the node is not configured,
/// <see cref="Configured"/> is false and the tests return early.
///
///   XRYPT_WALLET_RPC  absolute path to monero-wallet-rpc
///   XRYPT_DAEMON      node address, for example http://127.0.0.1:38081 (stagenet)
///   XRYPT_NETWORK     mainnet | stagenet | testnet | regtest   (default: stagenet)
///   XRYPT_ENHANCED    1 runs the whole suite as under Enhanced Security (Linux, as a normal user)
///
/// Regtest means a private chain from <c>monerod --regtest --offline --fixed-difficulty 1</c>. It uses mainnet
/// address formats, requires --allow-mismatched-daemon-version on the wallet side, and lets the funds tests mine blocks
/// on demand (see <see cref="MineAsync"/>). CI runs this setup.
/// </summary>
internal static class IntegrationEnv
{
    public static string? WalletRpc => Get("XRYPT_WALLET_RPC");
    public static string? Daemon => Get("XRYPT_DAEMON");

    [System.Runtime.CompilerServices.ModuleInitializer]
    internal static void CloseThisProcess()
    {
        if (OperatingSystem.IsLinux() && Get("XRYPT_ENHANCED") == "1")
        {
            Xrypt.Engine.Memory.ProcessHardening.Enable();
        }
    }

    private static string NetworkName => Get("XRYPT_NETWORK")?.ToLowerInvariant() ?? "stagenet";

    public static bool IsRegtest => NetworkName == "regtest";

    public static MoneroNetwork Network => NetworkName switch
    {
        "mainnet" or "regtest" => MoneroNetwork.Mainnet,
        "testnet" => MoneroNetwork.Testnet,
        _ => MoneroNetwork.Stagenet,
    };

    // The program detects a local regtest node by itself (it reports "fakechain"), which is the path these tests
    // should exercise; only a remote regtest node needs the explicit flag.
    public static WalletRpcOptions Options => new() { AllowMismatchedDaemonVersion = IsRegtest && !DaemonAddress.IsLoopback(Daemon) };

    /// <summary>Gets whether the binary and the node are set. An unconfigured test returns early and is reported as
    /// passed, so on a CI runner (GitHub sets CI=true) a missing setting, XRYPT_NETWORK included, throws instead: a
    /// renamed or lost variable must not turn the integration job green with nothing run.</summary>
    public static bool Configured
    {
        get
        {
            bool set = !string.IsNullOrWhiteSpace(WalletRpc) && !string.IsNullOrWhiteSpace(Daemon);
            if (RunningInCi && (!set || Get("XRYPT_NETWORK") is null))
            {
                throw new InvalidOperationException(
                    "CI=true, but XRYPT_WALLET_RPC, XRYPT_DAEMON or XRYPT_NETWORK is not set, so the integration tests would pass without running.");
            }

            return set;
        }
    }

    private static bool RunningInCi => string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase);

    public const string SkipReason =
        "SKIPPED: integration test not configured. Set XRYPT_WALLET_RPC and XRYPT_DAEMON " +
        "(and optionally XRYPT_NETWORK) to run this against a real node.";

    public static MoneroWalletService NewService() => new(WalletRpc!, Options);

    /// <summary>Serializes mining, because test classes run in parallel and two generateblocks calls on the same tip
    /// make monerod reject one block ("Block not accepted").</summary>
    private static readonly SemaphoreSlim MiningGate = new(1, 1);

    /// <summary>The most blocks one generateblocks call mines. On GitHub's Intel Mac, the slowest runner, a call of several
    /// hundred blocks ran past the old two-minute limit; the harness gave up while monerod kept mining, and every later
    /// call queued behind it until the suite failed. Short calls stay far inside the limit.</summary>
    private const int BlocksPerCall = 10;

    /// <summary>Mines <paramref name="blocks"/> regtest blocks whose coinbase pays <paramref name="address"/>, in calls of
    /// at most <see cref="BlocksPerCall"/>. With XRYPT_MINING_LOG set, it appends how long each call took to that file.</summary>
    public static async Task MineAsync(string address, int blocks)
    {
        await MiningGate.WaitAsync();
        try
        {
            for (int done = 0; done < blocks;)
            {
                int batch = Math.Min(BlocksPerCall, blocks - done);
                var took = System.Diagnostics.Stopwatch.StartNew();
                for (int attempt = 1; ; attempt++)
                {
                    try
                    {
                        await MineOnceAsync(address, batch);
                        break;
                    }
                    catch (InvalidOperationException ex) when (attempt < 3 && ex.Message.Contains("Block not accepted", StringComparison.Ordinal))
                    {
                        await Task.Delay(500); // the template was stale, so the next call builds on the new tip
                    }
                }

                done += batch;
                if (Get("XRYPT_MINING_LOG") is { } log)
                {
                    File.AppendAllText(log, $"{DateTime.UtcNow:HH:mm:ss} mined {batch} block(s) in {took.Elapsed.TotalSeconds:0.0} s{Environment.NewLine}");
                }
            }
        }
        finally
        {
            MiningGate.Release();
        }
    }

    private static async Task MineOnceAsync(string address, int blocks)
    {
        // A short call needs seconds on a fast runner; the headroom is for the slowest one.
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromMinutes(10) };
        var body = new
        {
            jsonrpc = "2.0",
            id = "0",
            method = "generateblocks",
            @params = new { amount_of_blocks = blocks, wallet_address = address },
        };
        // StringContent is used instead of PostAsJsonAsync, because JsonContent streams with chunked transfer encoding,
        // which the monerod epee HTTP server reads as an empty body (-32600 Invalid Request).
        using var content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json");
        using HttpResponseMessage resp = await http.PostAsync(new Uri(new Uri(Daemon!), "json_rpc"), content);
        resp.EnsureSuccessStatusCode();
        using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        if (doc.RootElement.TryGetProperty("error", out JsonElement err))
        {
            throw new InvalidOperationException("generateblocks failed: " + err);
        }
    }

    private static string? Get(string name)
    {
        string? v = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(v) ? null : v.Trim();
    }
}
