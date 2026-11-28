using System.ComponentModel;
using System.Security.Cryptography;
using Xrypt.Engine.Memory;

namespace Xrypt.App.Controls;

/// <summary>Holds what is typed into a vault password field (<see cref="SecretTextBox.Secret"/>) as
/// characters in pinned memory owned by this object. The memory is zeroed when it grows, when it is
/// cleared and at every lock (<see cref="ClearAll"/>). The text never becomes a string, because strings
/// cannot be wiped and a field bound to one leaves the password and every prefix of it in freed memory.
/// </summary>
public sealed class SecretText : INotifyPropertyChanged
{
    private static readonly List<WeakReference<SecretText>> Live = [];

    private char[] _chars = GC.AllocateArray<char>(64, pinned: true);
    private int _length;

    public SecretText()
    {
        lock (Live)
        {
            Live.RemoveAll(r => !r.TryGetTarget(out _));
            Live.Add(new WeakReference<SecretText>(this));
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Raised after every change (typing, pasting, <see cref="Clear"/>) on the thread that made it.</summary>
    public event Action? Changed;

    public int Length => _length;

    public bool IsEmpty => _length == 0;

    /// <summary>Gets the characters for code that reads them in place, such as a strength meter or a
    /// comparison. Callers must not keep the span or turn it into a string.</summary>
    public ReadOnlySpan<char> Span => _chars.AsSpan(0, _length);

    /// <summary>Replaces <paramref name="count"/> characters at <paramref name="start"/> with
    /// <paramref name="text"/>.</summary>
    public void Replace(int start, int count, ReadOnlySpan<char> text)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(start);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(start + count, _length);
        int length = _length - count + text.Length;
        if (length > _chars.Length)
        {
            char[] grown = GC.AllocateArray<char>(Math.Max(length, _chars.Length * 2), pinned: true);
            _chars.AsSpan(0, _length).CopyTo(grown);
            Zero(_chars);
            _chars = grown;
        }

        _chars.AsSpan(start + count, _length - start - count).CopyTo(_chars.AsSpan(start + text.Length));
        text.CopyTo(_chars.AsSpan(start));
        if (length < _length)
        {
            Zero(_chars.AsSpan(length, _length - length));
        }

        _length = length;
        Raise();
    }

    /// <summary>Replaces the whole content with <paramref name="text"/> (UI Automation input and the screen
    /// checks).</summary>
    public void Set(ReadOnlySpan<char> text) => Replace(0, _length, text);

    /// <summary>Zeroes the characters and empties the field.</summary>
    public void Clear()
    {
        bool had = _length > 0;
        Zero(_chars);
        _length = 0;
        if (had)
        {
            Raise();
        }
    }

    // A field that was never cleared (a screen dropped without a lock) is zeroed on collection instead of
    // being reused as is. The array is pinned and held only here, so it is still in place to zero.
    ~SecretText() => Zero(_chars);

    // ZeroMemory rather than Span.Clear, because the compiler may remove a clear of memory that is
    // never read again.
    private static void Zero(Span<char> chars) =>
        CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(chars));

    /// <summary>Returns a pinned copy for <see cref="PinnedSecret.FromPassword(char[])"/>, which zeroes
    /// it.</summary>
    public char[] ToPinnedArray()
    {
        char[] copy = GC.AllocateArray<char>(_length, pinned: true);
        Span.CopyTo(copy);
        return copy;
    }

    /// <summary>Returns the characters as a vault password, UTF-8 in a pinned buffer, with the intermediate copy
    /// zeroed.</summary>
    public PinnedSecret ToPassword() => PinnedSecret.FromPassword(ToPinnedArray());

    /// <summary>Compares with <paramref name="other"/> the way the vault does (Unicode normalization form
    /// C).</summary>
    public bool SameAs(SecretText other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return PinnedSecret.SamePassword(Span, other.Span);
    }

    /// <summary>Zeroes the characters of every password field, so nothing typed while unlocked outlives a
    /// lock.</summary>
    public static void ClearAll()
    {
        SecretText[] live;
        lock (Live)
        {
            Live.RemoveAll(r => !r.TryGetTarget(out _));
            live = Live.Select(r => r.TryGetTarget(out SecretText? s) ? s : null).OfType<SecretText>().ToArray();
        }

        foreach (SecretText secret in live)
        {
            secret.Clear();
        }
    }

    private void Raise()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Length)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsEmpty)));
        Changed?.Invoke();
    }
}
