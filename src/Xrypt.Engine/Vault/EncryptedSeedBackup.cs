using System.Buffers.Binary;
using System.Security.Cryptography;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

/// <summary>
/// A seed backup sealed under a passphrase, safe to keep in a folder a cloud service syncs. It uses the vault's own
/// primitives (<see cref="VaultCipher"/>): Argon2id at the vault's cost and AES-256-GCM, with a fresh salt and nonce for
/// every file. The layout is documented in PUBLIC-API.md, so a backup can be opened without the program.
/// <code>
///  0   7  "XRYPTSB"            the format
///  7   1  version              1
///  8   1  network              0 mainnet, 1 stagenet, 2 testnet
///  9   1  key derivation       1 = Argon2id, version 1.3
/// 10   4  memory in KiB        little-endian
/// 14   1  passes
/// 15   1  lanes
/// 16  16  salt
/// 32  12  nonce
/// 44  16  tag
/// 60   n  ciphertext          the text of the plain backup (<see cref="SeedBackupText"/>), UTF-8
/// </code>
/// The first 32 bytes are the associated data of the encryption, so a changed byte anywhere in the file, the network
/// and the cost included, fails the tag exactly as a wrong passphrase does. The header names no wallet, address or word.
/// </summary>
public static class EncryptedSeedBackup
{
    public const int HeaderBytes = 32;
    public const byte Version = 1;
    public const byte KdfArgon2id = 1;

    /// <summary>The longest file that is read: the words and a few lines of text are under a kilobyte.</summary>
    public const int MaxFileBytes = 16 * 1024;

    /// <summary>The most work a file may ask of a restore. The program writes 256 MiB and 4 passes on 4 lanes; a file
    /// beyond these bounds is not one the program wrote.</summary>
    private const int MaxMemoryKib = 1024 * 1024;
    private const int MaxPasses = 16;
    private const int MaxLanes = 16;

    private static ReadOnlySpan<byte> Magic => "XRYPTSB"u8;

    /// <summary>Lets a test or a screen check substitute cheaper Argon2 parameters for its own async flow.</summary>
    internal static readonly AsyncLocal<VaultCipher.Argon2Parameters?> ParametersForTesting = new();

    /// <summary>Returns the file that holds <paramref name="plaintext"/> sealed under <paramref name="password"/>, the
    /// vault's Argon2id cost unless <paramref name="kdf"/> gives another. The password is a pinned buffer made by
    /// <c>PinnedSecret.FromPassword</c>, which keeps what was typed in one normalization form.</summary>
    public static byte[] Seal(PinnedSecret password, ReadOnlySpan<byte> plaintext, MoneroNetwork network, VaultCipher.Argon2Parameters? kdf = null)
    {
        ArgumentOutOfRangeException.ThrowIfZero(password.Length);
        VaultCipher.Argon2Parameters p = kdf ?? ParametersForTesting.Value ?? VaultCipher.Argon2Parameters.Default;
        p.Validate();
        if (p.MemoryKib > MaxMemoryKib || p.Iterations > MaxPasses || p.Parallelism > MaxLanes)
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "These Argon2 settings are beyond what a restore accepts.");
        }

        byte[] header = new byte[HeaderBytes];
        Magic.CopyTo(header);
        header[7] = Version;
        header[8] = (byte)network;
        header[9] = KdfArgon2id;
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(10, 4), (uint)p.MemoryKib);
        header[14] = (byte)p.Iterations;
        header[15] = (byte)p.Parallelism;
        RandomNumberGenerator.Fill(header.AsSpan(16, VaultCipher.SaltSizeBytes));

        using PinnedSecret key = VaultCipher.DeriveKey(password, header.AsSpan(16, VaultCipher.SaltSizeBytes), p);
        byte[] sealedBody = VaultCipher.Encrypt(key, plaintext, header); // nonce, tag, ciphertext

        byte[] file = new byte[HeaderBytes + sealedBody.Length];
        header.CopyTo(file, 0);
        sealedBody.CopyTo(file, HeaderBytes);
        return file;
    }

    /// <summary>
    /// Opens a backup. Returns the plaintext (the caller disposes it) and the network the header names, or null when
    /// the passphrase is wrong, any byte of the file was changed, or the file is not one of these: the cases are not told
    /// apart, so nothing is learned by trying.
    /// </summary>
    public static PinnedSecret? TryOpen(PinnedSecret password, ReadOnlySpan<byte> file, out MoneroNetwork network)
    {
        network = MoneroNetwork.Mainnet;
        if (password.Length == 0 || file.Length < HeaderBytes + VaultCipher.NonceSizeBytes + VaultCipher.TagSizeBytes || file.Length > MaxFileBytes)
        {
            return null;
        }

        ReadOnlySpan<byte> header = file[..HeaderBytes];
        if (!header[..Magic.Length].SequenceEqual(Magic) || header[7] != Version || header[8] > (byte)MoneroNetwork.Testnet || header[9] != KdfArgon2id)
        {
            return null;
        }

        uint memory = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(10, 4));
        if (memory > MaxMemoryKib || header[14] > MaxPasses || header[15] > MaxLanes)
        {
            return null;
        }

        var p = new VaultCipher.Argon2Parameters((int)memory, header[14], header[15]);
        try
        {
            p.Validate();
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }

        using PinnedSecret key = VaultCipher.DeriveKey(password, header.Slice(16, VaultCipher.SaltSizeBytes), p);
        PinnedSecret? plaintext = VaultCipher.TryDecrypt(key, file[HeaderBytes..], header);
        if (plaintext is not null)
        {
            network = (MoneroNetwork)header[8];
        }

        return plaintext;
    }
}
