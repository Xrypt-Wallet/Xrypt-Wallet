using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Rpc;

/// <summary>Names what an offline signing file carries. The two computers exchange them in this order.</summary>
public enum OfflineFileKind
{
    /// <summary>The coins a watch-only wallet found, for the computer that signs.</summary>
    Outputs,

    /// <summary>The key images of those coins, for the watch-only wallet.</summary>
    KeyImages,

    /// <summary>A payment to review and sign, with the coins it needs.</summary>
    UnsignedPayment,

    /// <summary>A signed payment to broadcast.</summary>
    SignedPayment,
}

/// <summary>Says why an offline signing step was refused.</summary>
public enum OfflineProblem
{
    NotAnOfflineFile,
    TooLarge,
    NewerVersion,
    WrongKind,
    WrongNetwork,
    WrongWallet,
    Damaged,
    NotAllowedHere,
    KeyImagesMissing,
    Refused,
}

/// <summary>Reports a refused file or offline signing step. The message is Xrypt's own text and holds nothing from the
/// file or from wallet-rpc, whose errors can quote key images, so it may be shown and logged.</summary>
public sealed class OfflineSigningException(OfflineProblem problem, string message) : Exception(message)
{
    public OfflineProblem Problem { get; } = problem;
}

/// <summary>
/// Reads and writes the files that carry offline signing between two copies of one wallet. A file is text:
/// <code>
/// xrypt-offline 1 unsigned-payment mainnet
/// (base64 lines: 16-byte salt, 16-byte wallet mark, then nonce, tag and ciphertext of AES-256-GCM)
/// </code>
/// The key and the wallet mark come from the wallet's private view key and the salt (HKDF-SHA256), which both copies
/// hold, so whoever finds the file learns its kind, its network and its size, and two files of one wallet cannot be
/// linked by their content. The header, the salt and the mark are authenticated. This does not protect against whoever
/// controls the watch-only computer: that computer holds the view key and can write any file, which is why the signing
/// computer decodes a payment itself (<see cref="OfflineSigning"/>).
/// </summary>
public static class OfflineFile
{
    /// <summary>The largest file read. A wallet with ten thousand coins stays well below it.</summary>
    public const int MaxFileBytes = 16 * 1024 * 1024;

    private const string Magic = "xrypt-offline";
    private const string Version = "1";
    private const int LineLength = 76;
    private const int SaltSize = 16;
    private const int MarkSize = 16;

    /// <summary>Reads the file at <paramref name="path"/>, refusing one above <see cref="MaxFileBytes"/> before it is
    /// loaded.</summary>
    public static string ReadText(string path)
    {
        if (new FileInfo(path) is { Exists: true, Length: > MaxFileBytes })
        {
            throw TooLarge();
        }

        return RestrictedFiles.ReadBoundedText(path, MaxFileBytes);
    }

    /// <summary>Returns the file text for <paramref name="payload"/>.</summary>
    internal static string Write(OfflineFileKind kind, MoneroNetwork network, PinnedSecret viewKey, ReadOnlySpan<byte> payload)
    {
        string header = $"{Magic} {Version} {Name(kind)} {Name(network)}";
        byte[] salt = VaultCipher.RandomBytes(SaltSize);
        byte[] mark = WalletMark(viewKey, salt);
        using PinnedSecret key = FileKey(viewKey, salt);
        byte[] sealedPayload = VaultCipher.Encrypt(key, payload, AssociatedData(header, salt, mark));
        string body = Convert.ToBase64String([.. salt, .. mark, .. sealedPayload]);

        var text = new StringBuilder(header.Length + body.Length + (body.Length / LineLength) + 4);
        text.Append(header).Append('\n');
        for (int at = 0; at < body.Length; at += LineLength)
        {
            text.Append(body, at, Math.Min(LineLength, body.Length - at)).Append('\n');
        }

        if (text.Length > MaxFileBytes)
        {
            throw new OfflineSigningException(OfflineProblem.TooLarge, "This wallet has more coins than one file can hold.");
        }

        return text.ToString();
    }

    /// <summary>Returns the decrypted payload of <paramref name="text"/>, which has to be a file of
    /// <paramref name="expected"/> kind for this network and this wallet. The caller disposes it.</summary>
    /// <exception cref="OfflineSigningException">Says which of these does not hold.</exception>
    internal static PinnedSecret Read(string text, OfflineFileKind expected, MoneroNetwork network, PinnedSecret viewKey)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > MaxFileBytes)
        {
            throw TooLarge();
        }

        int end = text.IndexOf('\n');
        string header = (end < 0 ? text : text[..end]).TrimEnd('\r');
        string[] parts = header.Length <= 200 ? header.Split(' ') : [];
        if (parts.Length < 2 || parts[0] != Magic)
        {
            throw new OfflineSigningException(OfflineProblem.NotAnOfflineFile, "This is not an offline signing file made by Xrypt.");
        }

        if (parts[1] != Version)
        {
            throw new OfflineSigningException(OfflineProblem.NewerVersion,
                "This file was made by a different version of Xrypt. Use the same version on both computers.");
        }

        if (parts.Length != 4 || KindOf(parts[2]) is not { } kind || NetworkOf(parts[3]) is not { } fileNetwork)
        {
            throw Damaged();
        }

        if (kind != expected)
        {
            throw new OfflineSigningException(OfflineProblem.WrongKind, $"This file holds {Describe(kind)}. Choose a file with {Describe(expected)}.");
        }

        if (fileNetwork != network)
        {
            throw new OfflineSigningException(OfflineProblem.WrongNetwork, $"This file is for {Name(fileNetwork)}, and this wallet is on {Name(network)}. Switch to a wallet on that network.");
        }

        byte[] body;
        try
        {
            body = end < 0 ? [] : Convert.FromBase64String(text[(end + 1)..]);
        }
        catch (FormatException)
        {
            throw Damaged();
        }

        if (body.Length <= SaltSize + MarkSize)
        {
            throw Damaged();
        }

        byte[] salt = body[..SaltSize];
        byte[] mark = body[SaltSize..(SaltSize + MarkSize)];
        if (!CryptographicOperations.FixedTimeEquals(mark, WalletMark(viewKey, salt)))
        {
            throw new OfflineSigningException(OfflineProblem.WrongWallet, "This file belongs to a different wallet, or its start is damaged.");
        }

        using PinnedSecret key = FileKey(viewKey, salt);
        return VaultCipher.TryDecrypt(key, body.AsSpan(SaltSize + MarkSize), AssociatedData(header, salt, mark)) ?? throw Damaged();
    }

    internal static OfflineSigningException Damaged() =>
        new(OfflineProblem.Damaged, "This file is damaged or incomplete. Make it again on the other computer.");

    private static OfflineSigningException TooLarge() =>
        new(OfflineProblem.TooLarge, $"This file is larger than {MaxFileBytes / (1024 * 1024)} MB, so it was not read.");

    private static byte[] WalletMark(PinnedSecret viewKey, byte[] salt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, viewKey.UnsafeArray, MarkSize, salt, "xrypt-offline v1 wallet mark"u8.ToArray());

    private static PinnedSecret FileKey(PinnedSecret viewKey, byte[] salt)
    {
        var key = new PinnedSecret(VaultCipher.KeySizeBytes);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, viewKey.Span, key.Span, salt, "xrypt-offline v1 file key"u8);
        return key;
    }

    private static byte[] AssociatedData(string header, byte[] salt, byte[] mark)
    {
        byte[] line = Encoding.ASCII.GetBytes(header);
        byte[] length = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(length, line.Length);
        return [.. length, .. line, .. salt, .. mark];
    }

    private static string Name(OfflineFileKind kind) => kind switch
    {
        OfflineFileKind.Outputs => "outputs",
        OfflineFileKind.KeyImages => "key-images",
        OfflineFileKind.UnsignedPayment => "unsigned-payment",
        OfflineFileKind.SignedPayment => "signed-payment",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private static OfflineFileKind? KindOf(string name) =>
        Enum.GetValues<OfflineFileKind>().Where(k => Name(k) == name).Select(k => (OfflineFileKind?)k).FirstOrDefault();

    private static string Name(MoneroNetwork network) => network switch
    {
        MoneroNetwork.Mainnet => "mainnet",
        MoneroNetwork.Stagenet => "stagenet",
        MoneroNetwork.Testnet => "testnet",
        _ => throw new ArgumentOutOfRangeException(nameof(network)),
    };

    private static MoneroNetwork? NetworkOf(string name) =>
        Enum.GetValues<MoneroNetwork>().Where(n => Name(n) == name).Select(n => (MoneroNetwork?)n).FirstOrDefault();

    private static string Describe(OfflineFileKind kind) => kind switch
    {
        OfflineFileKind.Outputs => "outputs",
        OfflineFileKind.KeyImages => "key images",
        OfflineFileKind.UnsignedPayment => "a payment to sign",
        _ => "a signed payment",
    };
}
