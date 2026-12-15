namespace Xrypt.Engine.Vault;

public enum StrengthLevel { Empty, VeryWeak, Weak, Fair, Strong, VeryStrong }

/// <summary>
/// Estimates password entropy conservatively. It has no full dictionary model like zxcvbn, but on top of the
/// character-pool estimate it discounts the patterns people actually choose: repeats ("aaaa"), sequences
/// ("1234", "abcd", "dcba"), keyboard runs ("qwerty", "asdf") and a short list of very common passwords. Because
/// the vault file can be attacked offline, new passwords must reach <see cref="StrengthLevel.Fair"/>.
/// This estimate is never applied when unlocking an existing vault.
/// </summary>
public static class PasswordStrength
{
    /// <summary>The weakest level the app allows for a vault password.</summary>
    public const StrengthLevel MinimumAccepted = StrengthLevel.Fair;

    private static readonly string[] KeyboardRows = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

    // Very common passwords and trivial variants. They are matched ignoring case after leading and trailing
    // digits and symbols are trimmed, so "Password123!" and "!password1" both reduce to "password". An entry is
    // therefore stored in its trimmed form ("trustno" for "trustno1"), since an entry ending in a digit could
    // never match.
    private static readonly HashSet<string> CommonPasswords = new(StringComparer.Ordinal)
    {
        "password", "passw0rd", "qwerty", "qwertyuiop", "letmein", "welcome", "admin", "iloveyou",
        "monkey", "dragon", "football", "baseball", "sunshine", "princess", "master", "shadow",
        "monero", "bitcoin", "crypto", "wallet", "secret", "changeme", "abc", "abcdef", "abcdefgh",
        "trustno", "superman", "batman", "starwars", "whatever", "freedom", "hello", "login",
        "p@ssword", "qaz2wsx", "zaq12wsx",
    };

    private static readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> CommonBySpan = CommonPasswords.GetAlternateLookup<ReadOnlySpan<char>>();

    public static (StrengthLevel level, double bitsEstimate) Evaluate(ReadOnlySpan<char> pw)
    {
        if (pw.Length == 0)
        {
            return (StrengthLevel.Empty, 0);
        }

        bool hasLower = false, hasUpper = false, hasDigit = false, hasSymbol = false;
        foreach (char c in pw)
        {
            if (char.IsLower(c)) { hasLower = true; }
            else if (char.IsUpper(c)) { hasUpper = true; }
            else if (char.IsDigit(c)) { hasDigit = true; }
            else { hasSymbol = true; }
        }

        int pool = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSymbol ? 33 : 0);
        pool = Math.Max(pool, 2);

        // A character that only extends a pattern gives an attacker almost nothing to guess.
        int predictable = CountPredictable(pw);
        double effectiveLength = pw.Length - (0.8 * predictable);
        double bits = Math.Max(0, effectiveLength) * Math.Log2(pool);

        // Low variety and short length both reduce the estimate.
        int classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        if (classes <= 1) { bits *= 0.6; }
        if (pw.Length < 8) { bits *= 0.5; }

        if (IsCommon(pw))
        {
            bits = Math.Min(bits, 10);
        }

        StrengthLevel level = bits switch
        {
            < 28 => StrengthLevel.VeryWeak,
            < 40 => StrengthLevel.Weak,
            < 60 => StrengthLevel.Fair,
            < 80 => StrengthLevel.Strong,
            _ => StrengthLevel.VeryStrong,
        };

        return (level, bits);
    }

    /// <summary>
    /// Counts the characters, from the third of a run onward, that continue a repeat, an ascending or descending
    /// sequence, or a run along a keyboard row. The first two characters of a run are free, so "ab" counts as
    /// two choices and "abcdef" as little more than one.
    /// </summary>
    private static int CountPredictable(ReadOnlySpan<char> pw)
    {
        int predictable = 0;
        for (int i = 2; i < pw.Length; i++)
        {
            char a = char.ToLowerInvariant(pw[i - 2]), b = char.ToLowerInvariant(pw[i - 1]), c = char.ToLowerInvariant(pw[i]);
            bool isRepeat = a == b && b == c;
            bool isSequence = (b - a == 1 && c - b == 1) || (a - b == 1 && b - c == 1);
            if (isRepeat || isSequence || IsKeyboardRun(a, b, c))
            {
                predictable++;
            }
        }

        return predictable;
    }

    private static bool IsKeyboardRun(char a, char b, char c)
    {
        foreach (string row in KeyboardRows)
        {
            int ia = row.IndexOf(a), ib = row.IndexOf(b), ic = row.IndexOf(c);
            if (ia >= 0 && ib >= 0 && ic >= 0 && ((ib - ia == 1 && ic - ib == 1) || (ia - ib == 1 && ib - ic == 1)))
            {
                return true;
            }
        }

        return false;
    }

    // The password is lowercased into pinned memory that is cleared at once and looked up as a span. The meter
    // runs on every keystroke in a password field, and a string copy of the password could never be wiped.
    private static bool IsCommon(ReadOnlySpan<char> pw)
    {
        char[] lower = GC.AllocateArray<char>(pw.Length, pinned: true);
        try
        {
            pw.ToLowerInvariant(lower);
            // Trimmed at both ends, since "!password1" is as common as "password1!".
            ReadOnlySpan<char> core = ((ReadOnlySpan<char>)lower).Trim("0123456789!@#$%^&*.?_-+ ");
            return core.IsEmpty || CommonBySpan.Contains(core);
        }
        finally
        {
            Array.Clear(lower);
        }
    }
}
