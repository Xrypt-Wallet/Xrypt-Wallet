using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Money;

/// <summary>Describes the contents of a Monero address: the network and kind given by its prefix byte, the two public
/// keys and, for an integrated address, the payment id. Everything is decoded from the address text; wallet-rpc is not
/// involved.</summary>
public sealed record MoneroAddressKeys(MoneroNetwork Network, MoneroAddressKind Kind, string PublicSpendKey, string PublicViewKey, string PaymentId)
{
    /// <summary>Decodes <paramref name="address"/>, or returns null unless the Monero Base58 encoding (8 bytes in 11
    /// characters), a known network prefix and the 4-byte Keccak-256 checksum all hold. It is meant for addresses the
    /// wallet reported itself; typed input is checked by <see cref="MoneroAddress.Problem"/>.</summary>
    public static MoneroAddressKeys? TryDecode(string? address)
    {
        string text = (address ?? string.Empty).Trim();
        if (text.Length is not (95 or 106))
        {
            return null; // standard addresses and subaddresses have 95 characters and integrated ones 106
        }

        byte[]? bytes = DecodeBase58(text);
        if (bytes is null || bytes.Length < 1 + 32 + 32 + 4)
        {
            return null;
        }

        int payloadLength = bytes.Length - 4;
        byte[] hash = Keccak256.Hash(bytes.AsSpan(0, payloadLength));
        if (!hash.AsSpan(0, 4).SequenceEqual(bytes.AsSpan(payloadLength)))
        {
            return null;
        }

        (MoneroNetwork network, MoneroAddressKind kind)? known = bytes[0] switch
        {
            18 => (MoneroNetwork.Mainnet, MoneroAddressKind.Standard),
            19 => (MoneroNetwork.Mainnet, MoneroAddressKind.Integrated),
            42 => (MoneroNetwork.Mainnet, MoneroAddressKind.Subaddress),
            53 => (MoneroNetwork.Testnet, MoneroAddressKind.Standard),
            54 => (MoneroNetwork.Testnet, MoneroAddressKind.Integrated),
            63 => (MoneroNetwork.Testnet, MoneroAddressKind.Subaddress),
            24 => (MoneroNetwork.Stagenet, MoneroAddressKind.Standard),
            25 => (MoneroNetwork.Stagenet, MoneroAddressKind.Integrated),
            36 => (MoneroNetwork.Stagenet, MoneroAddressKind.Subaddress),
            _ => null,
        };

        // The payload is the prefix byte and two keys, plus an 8-byte payment id in an integrated address.
        if (known is not { } k || payloadLength != (k.kind == MoneroAddressKind.Integrated ? 1 + 64 + 8 : 1 + 64))
        {
            return null;
        }

        return new MoneroAddressKeys(
            k.network,
            k.kind,
            Convert.ToHexStringLower(bytes.AsSpan(1, 32)),
            Convert.ToHexStringLower(bytes.AsSpan(33, 32)),
            k.kind == MoneroAddressKind.Integrated ? Convert.ToHexStringLower(bytes.AsSpan(65, 8)) : string.Empty);
    }

    private const string Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// <summary>The encoded length of a block of 0 to 8 bytes, indexed by byte count (a full block of 8 bytes takes 11 characters).</summary>
    private static readonly int[] EncodedBlockSize = [0, 2, 3, 5, 6, 7, 9, 10, 11];

    private static byte[]? DecodeBase58(string text)
    {
        if (text.Length == 0)
        {
            return null;
        }

        int fullBlocks = text.Length / 11;
        int lastChars = text.Length % 11;
        int lastBytes = Array.IndexOf(EncodedBlockSize, lastChars);
        if (lastBytes < 0)
        {
            return null;
        }

        var result = new byte[fullBlocks * 8 + lastBytes];
        for (int block = 0; block <= fullBlocks; block++)
        {
            int chars = block < fullBlocks ? 11 : lastChars;
            int size = block < fullBlocks ? 8 : lastBytes;
            if (chars == 0)
            {
                break;
            }

            System.Numerics.BigInteger value = 0;
            foreach (char c in text.AsSpan(block * 11, chars))
            {
                int digit = Alphabet.IndexOf(c, StringComparison.Ordinal);
                if (digit < 0)
                {
                    return null;
                }

                value = value * 58 + digit;
            }

            if (value >> (8 * size) != 0)
            {
                return null; // the value overflows the block
            }

            for (int i = size - 1; i >= 0; i--)
            {
                result[block * 8 + i] = (byte)(value & 0xFF);
                value >>= 8;
            }
        }

        return result;
    }
}

/// <summary>The address kind named by the prefix byte.</summary>
public enum MoneroAddressKind
{
    /// <summary>The primary address of a wallet.</summary>
    Standard = 0,

    /// <summary>A primary address that also carries a payment id.</summary>
    Integrated = 1,

    /// <summary>A subaddress.</summary>
    Subaddress = 2,
}

/// <summary>Computes Keccak-256 with the original Keccak padding, as Monero does for the address checksum. NIST SHA-3
/// pads differently, so .NET's SHA3_256 produces other bytes and cannot be used here.</summary>
internal static class Keccak256
{
    private const int Rate = 136; // bytes absorbed per permutation, (1600 - 2 * 256) / 8

    private static readonly ulong[] RoundConstants =
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808aUL, 0x8000000080008000UL,
        0x000000000000808bUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008aUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000aUL,
        0x000000008000808bUL, 0x800000000000008bUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800aUL, 0x800000008000000aUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
    ];

    private static readonly int[] Rotations = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];

    private static readonly int[] Lanes = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

    internal static byte[] Hash(ReadOnlySpan<byte> data)
    {
        var state = new ulong[25];
        var block = new byte[Rate];
        int offset = 0;
        while (data.Length - offset >= Rate)
        {
            Absorb(state, data.Slice(offset, Rate));
            offset += Rate;
        }

        data[offset..].CopyTo(block);
        block[data.Length - offset] ^= 0x01;
        block[Rate - 1] ^= 0x80;
        Absorb(state, block);

        var hash = new byte[32];
        for (int i = 0; i < 4; i++)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(hash.AsSpan(i * 8), state[i]);
        }

        return hash;
    }

    private static void Absorb(ulong[] state, ReadOnlySpan<byte> block)
    {
        for (int i = 0; i < Rate / 8; i++)
        {
            state[i] ^= System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(block[(i * 8)..]);
        }

        Permute(state);
    }

    private static void Permute(ulong[] a)
    {
        Span<ulong> c = stackalloc ulong[5];
        for (int round = 0; round < 24; round++)
        {
            for (int x = 0; x < 5; x++)
            {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }

            for (int x = 0; x < 5; x++)
            {
                ulong d = c[(x + 4) % 5] ^ ulong.RotateLeft(c[(x + 1) % 5], 1);
                for (int y = 0; y < 25; y += 5)
                {
                    a[y + x] ^= d;
                }
            }

            ulong carry = a[1];
            for (int i = 0; i < 24; i++)
            {
                int lane = Lanes[i];
                ulong next = a[lane];
                a[lane] = ulong.RotateLeft(carry, Rotations[i]);
                carry = next;
            }

            for (int y = 0; y < 25; y += 5)
            {
                for (int x = 0; x < 5; x++)
                {
                    c[x] = a[y + x];
                }

                for (int x = 0; x < 5; x++)
                {
                    a[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
                }
            }

            a[0] ^= RoundConstants[round];
        }
    }
}
