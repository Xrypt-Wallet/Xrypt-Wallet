using System.Text.Json;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a send the network dropped stays in History as a failed entry. The wallet-rpc "failed" list is read,
/// and a transaction that also still appears as pending is shown once, as failed.
/// </summary>
public sealed class GetTransfersFailedTests
{
    private static readonly string TxA = new('a', 64);
    private static readonly string TxB = new('b', 64);

    [Fact]
    public void FailedListIsDeserialized()
    {
        string json = "{\"in\":[],\"out\":[],\"failed\":[{\"txid\":\"" + TxA + "\",\"amount\":5000,\"fee\":20,\"type\":\"failed\",\"timestamp\":7}]}";

        GetTransfersResult r = JsonSerializer.Deserialize<GetTransfersResult>(json)!;

        TransferEntry failed = Assert.Single(r.Failed);
        Assert.Equal(TxA, failed.TxId);
        Assert.Equal("failed", failed.Type);
        Assert.Equal(5000UL, failed.Amount);
    }

    [Fact]
    public void FailedPendingSendAppearsOnce()
    {
        var r = new GetTransfersResult
        {
            In = { new TransferEntry { TxId = TxB, Type = "in", Timestamp = 5 } },
            Pending = { new TransferEntry { TxId = TxA, Type = "pending", Timestamp = 9 } },
            Failed = { new TransferEntry { TxId = TxA, Type = "failed", Timestamp = 9 } },
        };

        List<TransferEntry> merged = MoneroWalletService.MergeTransfers(r);

        Assert.Equal(2, merged.Count);
        Assert.Equal("failed", Assert.Single(merged, t => t.TxId == TxA).Type);
        Assert.Equal("in", Assert.Single(merged, t => t.TxId == TxB).Type);
        Assert.Equal(TxA, merged[0].TxId); // newest first
    }

    [Fact]
    public void FailedOutgoingSendAppearsOnce()
    {
        var r = new GetTransfersResult
        {
            Out = { new TransferEntry { TxId = TxA, Type = "out", Timestamp = 3 } },
            Failed = { new TransferEntry { TxId = TxA, Type = "failed", Timestamp = 3 } },
        };

        Assert.Equal("failed", Assert.Single(MoneroWalletService.MergeTransfers(r)).Type);
    }

    [Fact]
    public void DateIsEmptyForZeroOrOutOfRangeTimestamp()
    {
        Assert.Equal("", new TransferEntry { Timestamp = 0 }.Date);
        Assert.Equal("", new TransferEntry { Timestamp = 253_402_300_800UL }.Date);
        Assert.Equal("", new TransferEntry { Timestamp = ulong.MaxValue }.Date);
        Assert.Matches(@"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$", new TransferEntry { Timestamp = 1_700_000_000UL }.Date);
    }
}
