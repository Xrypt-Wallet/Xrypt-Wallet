using System.Security.Cryptography;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Provides the vault's cryptographic primitives.
/// <list type="bullet">
/// <item>Key derivation uses Argon2id, which is memory-hard and resists GPU and ASIC guessing.</item>
/// <item>Encryption uses AES-256-GCM. Its 128-bit tag provides integrity and also serves as the password check,
/// so passwords are never compared as plaintext anywhere in the app.</item>
/// </list>
/// </summary>
public static class VaultCipher
{
    public const int KeySizeBytes = 32;   // AES-256
    public const int SaltSizeBytes = 16;
    public const int NonceSizeBytes = 12; // the standard 96-bit GCM nonce
    public const int TagSizeBytes = 16;   // 128-bit authentication tag

    /// <summary>
    /// Holds the Argon2id cost settings. The defaults are deliberately heavy for a desktop app that unlocks
    /// rarely. <see cref="MemoryKib"/> can be lowered for machines with very little memory, but not below 19 MiB.
    /// </summary>
    public sealed record Argon2Parameters(int MemoryKib, int Iterations, int Parallelism)
    {
        public static readonly Argon2Parameters Default = new(MemoryKib: 262_144 /* 256 MiB */, Iterations: 4, Parallelism: 4);

        // Upper bounds keep a damaged or hostile vault header from demanding a multi-terabyte allocation or an
        // unbounded amount of CPU time at unlock.
        private const int MaxMemoryKib = 1024 * 1024; // 1 GiB, also the encrypted seed backup limit
        private const int MaxIterations = 64;
        private const int MaxParallelism = 64;

        /// <summary>Ceiling for one independent derivation. VaultImage separately reserves enough work for both
        /// password forms and both independently salted slots before it allows an unlock.</summary>
        internal const long MaxWorkKib = 8L * 1024 * 1024; // 8 GiB of passes

        public void Validate()
        {
            if (MemoryKib < 19_456 || MemoryKib > MaxMemoryKib)
            {
                throw new ArgumentOutOfRangeException(nameof(MemoryKib), $"The Argon2 memory size has to be between 19 MiB and {MaxMemoryKib / 1024} MiB.");
            }

            if (Iterations < 2 || Iterations > MaxIterations)
            {
                throw new ArgumentOutOfRangeException(nameof(Iterations), $"The Argon2 pass count has to be between 2 and {MaxIterations}.");
            }

            if (Parallelism < 1 || Parallelism > MaxParallelism)
            {
                throw new ArgumentOutOfRangeException(nameof(Parallelism), $"The Argon2 lane count has to be between 1 and {MaxParallelism}.");
            }

            if ((long)MemoryKib * Iterations > MaxWorkKib)
            {
                throw new ArgumentOutOfRangeException(nameof(Iterations), $"The Argon2 memory size multiplied by the pass count cannot exceed {MaxWorkKib / (1024 * 1024)} GiB.");
            }
        }
    }

    /// <summary>Derives a 256-bit key from a password and salt with Argon2id.</summary>
    public static PinnedSecret DeriveKey(PinnedSecret password, ReadOnlySpan<byte> salt, Argon2Parameters p)
    {
        p.Validate();
        AttemptLimiter.BeginningDerivation();
        try
        {
            return DeriveWithArgon2(password, salt, p);
        }
        finally
        {
            ReleaseFreedMemory();
        }
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> under <paramref name="key"/>. The output is the 12-byte nonce, the
    /// 16-byte tag and then the ciphertext, which is as long as the plaintext.
    /// </summary>
    public static byte[] Encrypt(PinnedSecret key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException("The key has to be 32 bytes long.", nameof(key));
        }

        Span<byte> nonce = stackalloc byte[NonceSizeBytes];
        RandomNumberGenerator.Fill(nonce);

        byte[] output = new byte[NonceSizeBytes + TagSizeBytes + plaintext.Length];
        Span<byte> nonceOut = output.AsSpan(0, NonceSizeBytes);
        Span<byte> tagOut = output.AsSpan(NonceSizeBytes, TagSizeBytes);
        Span<byte> cipherOut = output.AsSpan(NonceSizeBytes + TagSizeBytes);
        nonce.CopyTo(nonceOut);

        using var aes = new AesGcm(key.Span, TagSizeBytes);
        aes.Encrypt(nonce, plaintext, cipherOut, tagOut, associatedData);
        return output;
    }

    /// <summary>
    /// Decrypts a blob produced by <see cref="Encrypt"/>. Returns null when the tag does not verify, which is the
    /// signal for a wrong password or altered data. Bad input never throws.
    /// </summary>
    public static PinnedSecret? TryDecrypt(PinnedSecret key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != KeySizeBytes || blob.Length < NonceSizeBytes + TagSizeBytes)
        {
            return null;
        }

        ReadOnlySpan<byte> nonce = blob.Slice(0, NonceSizeBytes);
        ReadOnlySpan<byte> tag = blob.Slice(NonceSizeBytes, TagSizeBytes);
        ReadOnlySpan<byte> ciphertext = blob.Slice(NonceSizeBytes + TagSizeBytes);

        var plaintext = new PinnedSecret(ciphertext.Length);
        try
        {
            using var aes = new AesGcm(key.Span, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext.Span, associatedData);
            return plaintext;
        }
        catch (Exception ex) when (ex is AuthenticationTagMismatchException or CryptographicException or ArgumentException)
        {
            // A wrong password, altered data and bad lengths all look the same to the caller.
            plaintext.Dispose();
            return null;
        }
    }

    public static byte[] RandomBytes(int count)
    {
        byte[] b = new byte[count];
        RandomNumberGenerator.Fill(b);
        return b;
    }

    private static PinnedSecret DeriveWithArgon2(PinnedSecret password, ReadOnlySpan<byte> salt, Argon2Parameters p)
    {
        if (password.Length == 0)
        {
            throw new ArgumentException("A key is not derived from an empty password.", nameof(password));
        }

        var key = new PinnedSecret(KeySizeBytes);
        try
        {
            Argon2Kdf.DeriveKey(password.Span, salt, p.MemoryKib, p.Iterations, p.Parallelism, key.Span);
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Returns to the system the memory the runtime freed but did not clear. Argon2 needs none of this, since
    /// <see cref="Argon2Kdf"/> zeroes its own memory. It is for what was there before it: a seed or a passphrase typed into an
    /// ordinary field leaves one string for each key pressed, and without this step they stay readable after a vault
    /// is created or unlocked. Each derivation therefore ends with a full, aggressive collection, as each lock does.
    /// </summary>
    private static void ReleaseFreedMemory() =>
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
}
