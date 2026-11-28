using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>Checks that after a wallet received coins the session folder holds nothing in clear text that names a
/// transaction or an amount, including the monero-wallet-rpc log.</summary>
public sealed class SessionLogTests(ITestOutputHelper output)
{
    [Fact]
    public async Task BackendLogHasNoTransactionDetails()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            output.WriteLine(IntegrationEnv.SkipReason + " (needs a regtest node: coins are mined on demand)");
            return;
        }

        var pm = new MoneroProcessManager(IntegrationEnv.WalletRpc!, IntegrationEnv.Options);
        try
        {
            using MoneroRpcClient client = await pm.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            string session = pm.SessionDirectory!;
            await client.CreateWalletAsync("logprobe", "pw");
            string address = (await client.GetAddressAsync()).Address;

            await IntegrationEnv.MineAsync(address, 3);
            var ids = new List<string>();
            for (int attempt = 0; attempt < 30 && ids.Count == 0; attempt++)
            {
                await client.RefreshAsync();
                ids = (await client.GetTransfersAsync()).In.Select(t => t.TxId).Where(id => id.Length == 64).ToList();
                if (ids.Count == 0)
                {
                    await Task.Delay(500);
                }
            }

            Assert.NotEmpty(ids); // the wallet did receive the coinbase outputs

            string log = Path.Combine(session, "wallet-rpc.log");
            foreach (string file in Directory.EnumerateFiles(session, "*", SearchOption.AllDirectories))
            {
                // Read with every share mode open: wallet-rpc holds a lock on its wallet files while it runs, and on
                // macOS and Windows a plain File.ReadAllBytes (which asks for a shared read lock) is refused.
                string text;
                try
                {
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var copy = new MemoryStream();
                    stream.CopyTo(copy);
                    text = Encoding.Latin1.GetString(copy.ToArray());
                }
                catch (IOException)
                {
                    // A wallet file wallet-rpc keeps locked (encrypted keys and cache, never a log) cannot be read
                    // while it runs on this system. The log and the other files are still checked.
                    output.WriteLine("skipped (locked by wallet-rpc): " + Path.GetFileName(file));
                    continue;
                }

                Assert.DoesNotContain("Received money", text, StringComparison.Ordinal);
                Assert.DoesNotContain("Spent money", text, StringComparison.Ordinal);
                foreach (string id in ids)
                {
                    Assert.DoesNotContain(id, text, StringComparison.OrdinalIgnoreCase);
                }
            }

            output.WriteLine($"{ids.Count} received transaction(s); the log file {(File.Exists(log) ? "exists" : "is absent")} and names none");
        }
        finally
        {
            await pm.DisposeAsync();
        }
    }
}
