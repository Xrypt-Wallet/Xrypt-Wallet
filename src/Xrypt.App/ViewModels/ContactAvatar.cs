using System.Text;

namespace Xrypt.App.ViewModels;

/// <summary>What the avatar of a contact shows: its initials and a hue of its own. The hue derives from the contact
/// ID, which is random and never changes, so a contact keeps its color through a rename, two contacts rarely share
/// one, and nothing about it can distinguish the contacts of a real profile from those of a decoy.</summary>
internal static class ContactAvatar
{
    /// <summary>Returns the first letter or digit of each of the first two words of <paramref name="name"/>, in
    /// capitals: "Bob's Books" gives BB and "Carol" gives C. A name without letters or digits shows its first
    /// character, and an empty one a question mark.</summary>
    internal static string Initials(string? name)
    {
        string text = name ?? string.Empty;
        var initials = new StringBuilder();
        int words = 0;
        foreach (string word in text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (Rune rune in word.EnumerateRunes())
            {
                if (Rune.IsLetterOrDigit(rune))
                {
                    initials.Append(rune.ToString().ToUpperInvariant());
                    words++;
                    break;
                }
            }

            if (words == 2)
            {
                break;
            }
        }

        if (initials.Length > 0)
        {
            return initials.ToString();
        }

        string trimmed = text.Trim();
        if (trimmed.Length == 0)
        {
            return "?";
        }

        return System.Globalization.StringInfo.GetNextTextElement(trimmed);
    }

    /// <summary>Returns a hue in degrees (0 up to 360) from <paramref name="id"/>, the same every time, using a hash
    /// fixed in the code rather than the runtime one, which differs between runs.</summary>
    internal static double Hue(string? id)
    {
        uint hash = 2166136261;
        foreach (byte b in Encoding.UTF8.GetBytes(id ?? string.Empty))
        {
            hash = (hash ^ b) * 16777619;
        }

        return hash % 360;
    }
}
