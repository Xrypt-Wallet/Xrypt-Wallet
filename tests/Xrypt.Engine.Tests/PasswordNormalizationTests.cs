using System.Text;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a password keys the same way whatever input method produced it (a precomposed accent, or a letter
/// followed by a combining mark). Keys come from Unicode normalization form C, and a slot keyed from the typed form
/// still opens with that form and maps to the same slot as before.
/// </summary>
public class PasswordNormalizationTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrtnfc_{Guid.NewGuid():N}.dat");

    // "Tieng Viet mat khau 2026" in Vietnamese, once precomposed and once as letters followed by combining marks.
    private const string Composed = "Ti\u1EBFng Vi\u1EC7t m\u1EADt kh\u1EA9u 2026";
    private static readonly string Decomposed = Composed.Normalize(NormalizationForm.FormD);

    public void Dispose()
    {
        try
        {
            File.Delete(_path + ".attempts.json");
            File.Delete(_path);
        }
        catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private static PinnedSecret Typed(string text) => PinnedSecret.FromPassword(text.ToCharArray());

    /// <summary>Returns the UTF-8 of the text exactly as typed, without normalization.</summary>
    private static PinnedSecret RawUtf8(string text) => new(Encoding.UTF8.GetBytes(text));

    private static WalletCredentials Wallet(string words) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "ABCDEF",
    };

    private string? Opens(PinnedSecret password)
    {
        using (password)
        {
            return VaultStore.Load(_path).Unlock(password)?.Secrets.Mnemonic;
        }
    }

    [Fact]
    public void PasswordKeysComposedAndKeepsTypedFormWhenDifferent()
    {
        Assert.NotEqual(Composed, Decomposed);
        char[] decomposed = Decomposed.ToCharArray();
        using (PinnedSecret fromDecomposed = PinnedSecret.FromPassword(decomposed))
        {
            Assert.Equal(Encoding.UTF8.GetBytes(Composed), fromDecomposed.Span.ToArray());
            Assert.Equal(Encoding.UTF8.GetBytes(Decomposed), fromDecomposed.AsTyped!.Span.ToArray());
            Assert.All(decomposed, c => Assert.Equal('\0', c)); // the typed characters are wiped
        }

        using (PinnedSecret fromComposed = Typed(Composed))
        {
            Assert.Equal(Encoding.UTF8.GetBytes(Composed), fromComposed.Span.ToArray());
            Assert.Null(fromComposed.AsTyped);
        }

        // Text that cannot be normalized (an unpaired surrogate) is used exactly as typed.
        using PinnedSecret lone = Typed("pass\uD800word");
        Assert.Equal(Encoding.UTF8.GetBytes("pass\uD800word"), lone.Span.ToArray());
        Assert.Null(lone.AsTyped);
    }

    [Fact]
    public void NewVaultOpensWithEitherForm()
    {
        using (PinnedSecret main = Typed(Decomposed))
        {
            VaultStore.Create(_path, main, Wallet("real seed words"), argon: FastArgon);
        }

        Assert.Equal("real seed words", Opens(Typed(Composed)));
        Assert.Equal("real seed words", Opens(Typed(Decomposed)));
        Assert.Null(Opens(Typed("Tieng Viet mat khau 2026")));
    }

    [Fact]
    public void SlotKeyedFromTypedFormOpensAndIsComposedOnChange()
    {
        using (PinnedSecret main = RawUtf8(Decomposed))
        {
            VaultStore.Create(_path, main, Wallet("real seed words"), argon: FastArgon);
        }

        Assert.Equal("real seed words", Opens(Typed(Decomposed)));

        // A password change, here to the same text, keys it composed, after which either form opens it.
        using (PinnedSecret current = Typed(Decomposed))
        using (PinnedSecret next = Typed(Decomposed))
        {
            Assert.True(VaultStore.Load(_path).ChangePassword(current, next, new AttemptLimiter(_path + ".attempts.json")).IsRight);
        }

        Assert.Equal("real seed words", Opens(Typed(Composed)));
        Assert.Equal("real seed words", Opens(Typed(Decomposed)));
    }

    /// <summary>Two raw-keyed passwords that differ only in Unicode form each keep opening their own slot, because
    /// the typed form is tried first.</summary>
    [Fact]
    public void EachRawKeyedPasswordKeepsItsSlot()
    {
        using (PinnedSecret main = RawUtf8(Composed))
        using (PinnedSecret duress = RawUtf8(Decomposed))
        {
            VaultStore.Create(_path, main, Wallet("real seed words"), duress, Wallet("decoy seed words"), FastArgon);
        }

        Assert.Equal("decoy seed words", Opens(Typed(Decomposed)));
        Assert.Equal("real seed words", Opens(Typed(Composed)));
    }

    [Fact]
    public void PasswordsDifferingOnlyInFormAreEqual()
    {
        Assert.True(PinnedSecret.SamePassword(Composed, Decomposed));
        Assert.True(PinnedSecret.SamePassword("plain", "plain"));
        Assert.False(PinnedSecret.SamePassword(Composed, "Tieng Viet mat khau 2026"));
        Assert.False(PinnedSecret.SamePassword("a\uD800", "a\uDC00"));

        // A duress password equal to the main password in another form is therefore refused at creation,
        using (PinnedSecret main = Typed(Composed))
        using (PinnedSecret duress = Typed(Decomposed))
        {
            Assert.Throws<ArgumentException>(() =>
                VaultStore.Create(_path, main, Wallet("real seed words"), duress, Wallet("decoy seed words"), FastArgon));
        }

        Assert.False(File.Exists(_path));

        // and so is a new password for one slot that would open the other.
        using (PinnedSecret main = Typed("main-password-123"))
        using (PinnedSecret duress = Typed(Composed))
        {
            VaultStore.Create(_path, main, Wallet("real seed words"), duress, Wallet("decoy seed words"), FastArgon);
        }

        using PinnedSecret current = Typed("main-password-123");
        using PinnedSecret collides = Typed(Decomposed);
        Assert.Throws<ArgumentException>(() => VaultStore.Load(_path).ChangePassword(current, collides, new AttemptLimiter(_path + ".attempts.json")));
        Assert.Equal("real seed words", Opens(Typed("main-password-123")));
    }

    /// <summary>The decoy slot is keyed from the raw decomposed bytes. A new main password typed composed, with the same
    /// visible text, would later open the decoy when typed decomposed, so its decomposed form is tried as well and the
    /// change is refused.</summary>
    [Fact]
    public void ComposedPasswordThatOpensRawDecomposedSlotIsRefused()
    {
        using (PinnedSecret main = Typed("main-password-123"))
        using (PinnedSecret duress = RawUtf8(Decomposed))
        {
            VaultStore.Create(_path, main, Wallet("real seed words"), duress, Wallet("decoy seed words"), FastArgon);
        }

        using (PinnedSecret composed = Typed(Composed))
        {
            Assert.Null(composed.AsTyped); // typed composed, so only the composed form exists
            using PinnedSecret? decomposed = composed.DecomposedForm();
            Assert.Equal(Encoding.UTF8.GetBytes(Decomposed), decomposed!.Span.ToArray());
        }

        using PinnedSecret current = Typed("main-password-123");
        using PinnedSecret next = Typed(Composed);
        Assert.Throws<ArgumentException>(() => VaultStore.Load(_path).ChangePassword(current, next, new AttemptLimiter(_path + ".attempts.json")));
        Assert.Equal("real seed words", Opens(Typed("main-password-123")));
        Assert.Equal("decoy seed words", Opens(Typed(Decomposed)));

        // A plain ASCII password has no other form to try.
        using PinnedSecret plain = Typed("plain-password-456");
        Assert.Null(plain.DecomposedForm());
    }
}
