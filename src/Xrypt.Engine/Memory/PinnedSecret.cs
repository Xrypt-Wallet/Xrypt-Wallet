using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Owns a pinned byte buffer, which the collector cannot move or copy, and zeroes it on disposal. It holds
/// everything derived from a password: the raw password bytes, derived keys and decrypted secrets.
///
/// In a managed runtime this protection is partial. The runtime can still make short-lived copies, for example
/// while the password string is first built. The buffer keeps that exposure small without removing it.
/// </summary>
public sealed class PinnedSecret : IDisposable
{
    /// <summary>Test hook run when a buffer that nothing disposed is collected, for those made in the test's own flow. Null
    /// in the app.</summary>
    internal static readonly AsyncLocal<Action?> MissedForTesting = new();

    private readonly byte[] _data;
    private readonly Action? _missed = MissedForTesting.Value;
    private bool _disposed;

    public PinnedSecret(int length)
    {
        // Allocated on the pinned object heap instead of pinned in place. An array pinned among ordinary objects
        // stops compaction around it, which would keep freed secrets next to it (such as the strings of a typed
        // seed) readable until disposal.
        _data = GC.AllocateArray<byte>(length, pinned: true);
    }

    public PinnedSecret(ReadOnlySpan<byte> source) : this(source.Length)
    {
        source.CopyTo(_data);
    }

    public int Length => _data.Length;

    public Span<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _data;
        }
    }

    public byte[] UnsafeArray
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _data;
        }
    }

    /// <summary>
    /// Gets the UTF-8 of the password exactly as typed, for a password whose typed form is not in Unicode
    /// normalization form C (this buffer holds the composed form). A vault may have been keyed from the typed
    /// form, so opening tries it first (see <see cref="VaultImage.TryOpen"/>), while a newly set password is
    /// keyed from the composed form. Null when both forms are identical. Disposed together with this buffer.
    /// </summary>
    internal PinnedSecret? AsTyped { get; private set; }

    /// <summary>
    /// Gets whether the password this buffer was made from (see <see cref="FromPassword"/>) held an unpaired UTF-16
    /// surrogate. UTF-8 cannot encode one and puts U+FFFD in its place, so such passwords that differ only there give
    /// the same key. A vault keyed from one still opens, but no new password may be one (see
    /// <see cref="RejectUnstorable"/>).
    /// </summary>
    internal bool HasUnpairedSurrogate { get; private set; }

    /// <summary>The message for a new password that holds a character UTF-8 cannot encode.</summary>
    internal const string UnstorableMessage = "This password contains a character that cannot be stored. Choose a different one.";

    /// <summary>Returns a plain copy of the bytes, which the caller is then responsible for wiping.</summary>
    public byte[] ToArray() => Span.ToArray();

    [MethodImpl(MethodImplOptions.NoInlining)]
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_data);
        AsTyped?.Dispose();
        _disposed = true;
        GC.SuppressFinalize(this);
    }

    // A buffer whose Dispose was missed is zeroed on collection rather than left in place, since the pinned heap is
    // never compacted and the bytes would stay readable until that memory is reused. The array is held only here, so
    // it is still in place to zero. The typed form has its own finalizer.
    ~PinnedSecret()
    {
        CryptographicOperations.ZeroMemory(_data);
        _missed?.Invoke();
    }

    /// <summary>
    /// Encodes a password as UTF-8 in a pinned, wipeable buffer and clears the source characters. The text is
    /// first brought to Unicode normalization form C, so the same visible password entered with a different
    /// input method (precomposed or combining accents) produces the same bytes and therefore the same key. When
    /// the typed form differs, it is kept as <see cref="AsTyped"/> for vaults keyed from it. Text that cannot be
    /// normalized (an unpaired surrogate) is encoded as typed.
    /// </summary>
    public static PinnedSecret FromPassword(char[] password)
    {
        ArgumentNullException.ThrowIfNull(password);
        char[]? composed = null;
        try
        {
            bool hasUnpaired = HasUnpaired(password);
            composed = Composed(password);
            if (composed is null)
            {
                PinnedSecret typed = Utf8(password);
                typed.HasUnpairedSurrogate = hasUnpaired;
                return typed;
            }

            PinnedSecret buffer = Utf8(composed);
            try
            {
                buffer.AsTyped = Utf8(password);
                buffer.HasUnpairedSurrogate = hasUnpaired;
                return buffer;
            }
            catch
            {
                buffer.Dispose(); // wipes the composed password instead of leaving it to the collector
                throw;
            }
        }
        finally
        {
            Array.Clear(password);
            if (composed is not null)
            {
                Array.Clear(composed);
            }
        }
    }

    /// <summary>Returns true when <paramref name="a"/> and <paramref name="b"/> are the same password once both
    /// are in normalization form C, the form <see cref="FromPassword"/> keys from. Text that cannot be normalized
    /// is compared ordinally.</summary>
    public static bool SamePassword(ReadOnlySpan<char> a, ReadOnlySpan<char> b)
    {
        char[]? left = null;
        char[]? right = null;
        try
        {
            left = Composed(a);
            right = Composed(b);
            ReadOnlySpan<char> first = left is null ? a : left;
            ReadOnlySpan<char> second = right is null ? b : right;
            return first.SequenceEqual(second);
        }
        finally
        {
            if (left is not null)
            {
                Array.Clear(left);
            }

            if (right is not null)
            {
                Array.Clear(right);
            }
        }
    }

    /// <summary>
    /// Returns this password in normalization form D (base letters followed by combining accents). A slot keyed
    /// from a password typed that way opens with this form, whatever form this buffer was built from (it is then
    /// the <see cref="AsTyped"/> form). Null when it matches this buffer or <see cref="AsTyped"/>, or when the
    /// text cannot be normalized. The caller disposes the result.
    /// </summary>
    internal PinnedSecret? DecomposedForm()
    {
        char[]? chars = null;
        char[]? decomposed = null;
        try
        {
            chars = GC.AllocateArray<char>(Encoding.UTF8.GetCharCount(Span), pinned: true);
            Encoding.UTF8.GetChars(Span, chars);
            decomposed = Normalized(chars, NormalizationForm.FormD);
            if (decomposed is null)
            {
                return null;
            }

            PinnedSecret form = Utf8(decomposed);
            if (AsTyped is { } typed && typed.Span.SequenceEqual(form.Span))
            {
                form.Dispose();
                return null;
            }

            return form;
        }
        finally
        {
            if (chars is not null)
            {
                Array.Clear(chars);
            }

            if (decomposed is not null)
            {
                Array.Clear(decomposed);
            }
        }
    }

    /// <summary>Throws <see cref="ArgumentException"/> when <paramref name="newPassword"/>, about to become a vault
    /// password, held an unpaired surrogate (see <see cref="HasUnpairedSurrogate"/>). Checks that a password opens
    /// something stay tolerant, so a vault keyed from such a password still opens.</summary>
    internal static void RejectUnstorable(PinnedSecret newPassword, string paramName)
    {
        if (newPassword.HasUnpairedSurrogate)
        {
            throw new ArgumentException(UnstorableMessage, paramName);
        }
    }

    private static bool HasUnpaired(ReadOnlySpan<char> text)
    {
        for (int i = 0; i < text.Length; i++)
        {
            if (char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++; // a valid pair
            }
            else if (char.IsSurrogate(text[i]))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns the NFC form of <paramref name="text"/> in a pinned array the caller clears, or null when
    /// the text is already composed or cannot be normalized.</summary>
    private static char[]? Composed(ReadOnlySpan<char> text) => Normalized(text, NormalizationForm.FormC);

    private static char[]? Normalized(ReadOnlySpan<char> text, NormalizationForm form)
    {
        try
        {
            if (text.IsNormalized(form))
            {
                return null;
            }

            char[] normalized = GC.AllocateArray<char>(text.GetNormalizedLength(form), pinned: true);
            if (!text.TryNormalize(normalized, out int written, form) || written != normalized.Length)
            {
                Array.Clear(normalized);
                return null;
            }

            return normalized;
        }
        catch (ArgumentException)
        {
            return null; // an unpaired surrogate cannot be normalized, so the typed text is used
        }
    }

    /// <summary>Encodes <paramref name="text"/> as UTF-8 into a new buffer. If encoding throws, the buffer is
    /// disposed so that no part of a password is left for the collector.</summary>
    private static PinnedSecret Utf8(ReadOnlySpan<char> text)
    {
        var buffer = new PinnedSecret(Encoding.UTF8.GetByteCount(text));
        try
        {
            Encoding.UTF8.GetBytes(text, buffer.Span);
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }
}
