using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Money;

/// <summary>
/// Performs quick plausibility checks on a Monero address (alphabet, length and network prefix) so that obvious
/// mistakes such as the wrong network, a truncated paste or a stray character get a clear message before a send is
/// tried. <see cref="Problem"/> does not verify the checksum; <see cref="ChecksumProblem"/> does, before a payment is
/// built. monero-wallet-rpc remains the authority and rejects an invalid address at transfer time.
/// </summary>
public static class MoneroAddress
{
    // The Bitcoin base58 alphabet, which leaves out 0, O, I and l.
    private const string Base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    public const string NotValidText = "That is not a valid Monero address for this network.";

    /// <summary>Returns <see cref="NotValidText"/> unless <paramref name="address"/> decodes in full (Base58 blocks, a
    /// known prefix and the Keccak-256 checksum) to an address on <paramref name="network"/>, and null when it does. A
    /// mistyped character in the middle passes <see cref="Problem"/> and is caught here.</summary>
    public static string? ChecksumProblem(string? address, MoneroNetwork network) =>
        MoneroAddressKeys.TryDecode(address) is { } keys && keys.Network == network ? null : NotValidText;

    /// <summary>
    /// Returns null when the address passes the checks for <paramref name="network"/>, or else a short reason
    /// that can be shown to the user as is.
    /// </summary>
    public static string? Problem(string? address, MoneroNetwork network)
    {
        string trimmed = (address ?? string.Empty).Trim();

        if (trimmed.Length == 0)
        {
            return "Enter a destination address.";
        }

        if (trimmed.Length != 95 && trimmed.Length != 106)
        {
            return $"Expected 95 characters or 106 for an integrated address. This address has {trimmed.Length}.";
        }

        foreach (char c in trimmed)
        {
            if (Base58.IndexOf(c) < 0)
            {
                return $"The address contains an invalid character ('{c}').";
            }
        }

        char lead = trimmed[0];
        bool isNetworkMatch = network switch
        {
            MoneroNetwork.Mainnet => lead is '4' or '8',
            MoneroNetwork.Testnet => lead is '9' or 'A' or 'B',
            MoneroNetwork.Stagenet => lead is '5' or '7',
            _ => false,
        };

        if (!isNetworkMatch)
        {
            return $"That does not look like a {network} address (it starts with '{lead}'). Check that you are on the right network.";
        }

        return null;
    }

    /// <summary>Returns true when the text has the shape of an address on any network (length, alphabet, first character).</summary>
    public static bool LooksLikeAny(string? text)
    {
        string trimmed = (text ?? string.Empty).Trim();
        return trimmed.Length is 95 or 106
               && trimmed[0] is '4' or '8' or '9' or 'A' or 'B' or '5' or '7'
               && trimmed.All(c => Base58.Contains(c, StringComparison.Ordinal));
    }

    /// <summary>Returns the address in <paramref name="text"/>, whether given bare or inside a monero: link, or null.</summary>
    public static string? AddressIn(string? text)
    {
        string candidate = (text ?? string.Empty).Trim();
        if (MoneroUri.IsUri(candidate))
        {
            candidate = MoneroUri.TryParse(candidate, out _)?.Address.Trim() ?? string.Empty;
        }

        return LooksLikeAny(candidate) ? candidate : null;
    }

    /// <summary>
    /// Returns true when an address placed on the clipboard has since been replaced by a different address. That is
    /// the signature of clipboard-swapping malware, which substitutes its own address the moment one is copied so the
    /// payer pastes the wrong one. Anything that is not an address (text, an image) does not count as a swap. What is on
    /// the clipboard now is read leniently (<see cref="AddressForSwapTest"/>), so a link the strict parser refuses but
    /// another wallet would pay still counts.
    /// </summary>
    public static bool IsSwap(string? copied, string? now) =>
        AddressIn(copied) is { } before && AddressForSwapTest(now) is { } after && !string.Equals(before, after, StringComparison.Ordinal);

    /// <summary>Returns the address that <paramref name="text"/> carries for the swap test: a bare address, or the
    /// address part of anything shaped like a monero: link (after the scheme and an optional "//", up to the first '?'
    /// or '#'), even a link that <see cref="MoneroUri.TryParse"/> refuses, such as one with a payment ID or a repeated
    /// parameter. Paying still uses the strict parser.</summary>
    public static string? AddressForSwapTest(string? text)
    {
        string candidate = (text ?? string.Empty).Trim();
        if (MoneroUri.IsUri(candidate))
        {
            string rest = candidate[(candidate.IndexOf(':', StringComparison.Ordinal) + 1)..];
            if (rest.StartsWith("//", StringComparison.Ordinal))
            {
                rest = rest[2..];
            }

            int end = rest.IndexOfAny(['?', '#']);
            candidate = (end >= 0 ? rest[..end] : rest).Trim();
        }

        return LooksLikeAny(candidate) ? candidate : null;
    }

    /// <summary>The number of characters at each end that <see cref="IsLookalike"/> compares, matching what people check by eye.</summary>
    public const int LookalikeEnds = 4;

    /// <summary>
    /// Returns true for a different address whose first and last characters match those of <paramref name="known"/>.
    /// Address poisoning relies on such lookalikes of addresses the victim pays regularly. Network prefixes constrain the first characters,
    /// so the eight positions are not eight independent Base58 draws.
    /// </summary>
    public static bool IsLookalike(string? candidate, string? known)
    {
        string a = (candidate ?? string.Empty).Trim();
        string b = (known ?? string.Empty).Trim();
        return a.Length >= 2 * LookalikeEnds && b.Length >= 2 * LookalikeEnds
               && !string.Equals(a, b, StringComparison.Ordinal)
               && a.AsSpan(0, LookalikeEnds).SequenceEqual(b.AsSpan(0, LookalikeEnds))
               && a.AsSpan(a.Length - LookalikeEnds).SequenceEqual(b.AsSpan(b.Length - LookalikeEnds));
    }
}
