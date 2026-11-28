using System.Buffers;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that the wallet-rpc login line is built without a buffer from the shared runtime pool. An
/// interpolated string uses one, and the pool hands it to the next renter uncleared, so the login would remain readable
/// in process memory.</summary>
public sealed class RpcLoginPoolTests
{
    private static bool PoolHolds(string needle)
    {
        var rented = new List<char[]>();
        try
        {
            // Rent what the pool would hand out next, for every buffer size a short line could have used.
            for (int size = 16; size <= 4096; size *= 2)
            {
                for (int i = 0; i < 8; i++)
                {
                    char[] array = ArrayPool<char>.Shared.Rent(size);
                    rented.Add(array);
                    if (new string(array).Contains(needle, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        finally
        {
            foreach (char[] array in rented)
            {
                ArrayPool<char>.Shared.Return(array, clearArray: true);
            }
        }
    }

    private static string Interpolated(string user, string password) => $"rpc-login={user}:{password}\n";

    [Fact]
    public void LoginLineMatchesConfigFormat()
    {
        byte[] line = MoneroProcessManager.RpcLoginLine("0123abcd", "f00dfeedf00dfeed");
        Assert.Equal("rpc-login=0123abcd:f00dfeedf00dfeed\n", Encoding.ASCII.GetString(line));
    }

    [Fact]
    public void LoginLineLeavesSharedPoolClean()
    {
        string user = "u" + Guid.NewGuid().ToString("N");
        string password = "p" + Guid.NewGuid().ToString("N");

        // This shows the detector works: the interpolated form leaves the login in the pool.
        _ = Interpolated(user, password);
        Assert.True(PoolHolds(password), "the check cannot see what an interpolated string leaves, so it proves nothing");

        string user2 = "u" + Guid.NewGuid().ToString("N");
        string password2 = "p" + Guid.NewGuid().ToString("N");
        byte[] line = MoneroProcessManager.RpcLoginLine(user2, password2);
        Assert.False(PoolHolds(password2));
        Assert.False(PoolHolds(user2));
        Assert.Equal(user2.Length + password2.Length + "rpc-login=".Length + 2, line.Length);
    }
}
