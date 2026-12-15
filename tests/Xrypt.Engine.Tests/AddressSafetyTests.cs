using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the defenses against clipboard swapping (a copied address replaced by another) and address
/// poisoning (an address crafted to start and end like a known one).</summary>
public sealed class AddressSafetyTests
{
    private const string Base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// <summary>Builds an address-shaped string without a valid checksum, since these checks only look at shape.</summary>
    private static string Address(char first, int seed, int length = 95)
    {
        var rng = new Random(seed);
        return first + new string([.. Enumerable.Range(0, length - 1).Select(_ => Base58[rng.Next(Base58.Length)])]);
    }

    /// <summary>Builds a different address that shares the first and last <paramref name="ends"/> characters.</summary>
    private static string Lookalike(string of, int ends)
    {
        string middle = Address('4', of.GetHashCode(StringComparison.Ordinal))[ends..^ends];
        return of[..ends] + middle + of[^ends..];
    }

    [Fact]
    public void LooksLikeAnyAcceptsEveryNetworkPrefix()
    {
        foreach (char first in "489AB57")
        {
            Assert.True(MoneroAddress.LooksLikeAny(Address(first, first)));
        }

        Assert.True(MoneroAddress.LooksLikeAny(Address('4', 1, length: 106)));
        Assert.False(MoneroAddress.LooksLikeAny(Address('4', 2, length: 94)));
        Assert.False(MoneroAddress.LooksLikeAny(Address('1', 3)));
        Assert.False(MoneroAddress.LooksLikeAny(Address('4', 4)[..94] + "0")); // 0 is not in the base58 alphabet
        Assert.False(MoneroAddress.LooksLikeAny("a txid or a note"));
        Assert.False(MoneroAddress.LooksLikeAny(null));
    }

    [Fact]
    public void AddressInReadsBareAndLinkedAddresses()
    {
        string address = Address('4', 5);
        Assert.Equal(address, MoneroAddress.AddressIn("monero:" + address + "?tx_amount=1.5"));
        Assert.Equal(address, MoneroAddress.AddressIn("  " + address + "\n"));
        Assert.Null(MoneroAddress.AddressIn("monero:not-an-address"));
        Assert.Null(MoneroAddress.AddressIn("hello"));
    }

    [Fact]
    public void IsSwapOnlyForADifferentAddress()
    {
        string ours = Address('4', 6);
        string theirs = Address('4', 7);
        Assert.True(MoneroAddress.IsSwap(ours, theirs));
        Assert.True(MoneroAddress.IsSwap("monero:" + ours + "?tx_amount=2", theirs));
        Assert.True(MoneroAddress.IsSwap(ours, Lookalike(ours, 6)));

        Assert.False(MoneroAddress.IsSwap(ours, ours + " "));                  // the same address
        Assert.False(MoneroAddress.IsSwap(ours, "monero:" + ours));           // the same, as a link
        Assert.False(MoneroAddress.IsSwap(ours, "something the user copied")); // not an address
        Assert.False(MoneroAddress.IsSwap(ours, null));                       // cleared
        Assert.False(MoneroAddress.IsSwap("a transaction id", theirs));       // the copied text was not an address
    }

    [Fact]
    public void IsLookalikeWhenBothEndsMatch()
    {
        string known = Address('4', 8);
        Assert.True(MoneroAddress.IsLookalike(Lookalike(known, 4), known));
        Assert.True(MoneroAddress.IsLookalike(Lookalike(known, 8), known));
        string onlyThree = known[..3] + (known[3] == 'z' ? 'y' : 'z') + known[4..^4] + (known[^4] == 'A' ? 'B' : 'A') + known[^3..];
        Assert.False(MoneroAddress.IsLookalike(onlyThree, known));

        Assert.False(MoneroAddress.IsLookalike(known, known));                // the address itself
        Assert.False(MoneroAddress.IsLookalike(" " + known + " ", known));
        Assert.False(MoneroAddress.IsLookalike(Address('4', 9), known));      // an unrelated address
        Assert.False(MoneroAddress.IsLookalike(known[..^1] + (known[^1] == 'z' ? 'y' : 'z'), known)); // its end differs
        Assert.False(MoneroAddress.IsLookalike(string.Empty, known));
        Assert.False(MoneroAddress.IsLookalike(null, null));
    }
}
