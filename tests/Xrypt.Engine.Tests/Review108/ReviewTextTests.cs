using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review108;

/// <summary>U1 and U3 of 1.0.8: the text the send form and the review build from an address, a contact name and the words of a
/// request. How an address is read out, what Send now is called, and which saved contacts a request's words name.</summary>
public sealed class ReviewTextTests
{
    private const string Address = "5AbCdEfGhJkLmNpQrStUvWxYz123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz1234";

    [Fact]
    public void AnAddressIsReadInGroupsOfFour()
    {
        string spoken = ReviewText.InGroupsOfFour(Address);
        Assert.Equal(Address, spoken.Replace(" ", string.Empty, StringComparison.Ordinal));
        string[] groups = spoken.Split(' ');
        Assert.All(groups[..^1], g => Assert.Equal(4, g.Length));
        Assert.InRange(groups[^1].Length, 1, 4);
        Assert.Equal("5AbC dEfG hJkL", ReviewText.InGroupsOfFour(Address)[..14]);
    }

    [Theory]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    [InlineData("abc", "abc")]
    [InlineData("abcdefgh", "abcd efgh")]
    [InlineData(" abcde ", "abcd e")]
    public void ShortAndEmptyAddressesAreGrouped(string? text, string expected) =>
        Assert.Equal(expected, ReviewText.InGroupsOfFour(text));

    /// <summary>A name box that is full cuts an emoji in half. Such a name hides no other contact.</summary>
    [Fact]
    public void ANameCutInsideAnEmojiHidesNoOtherName()
    {
        string cut = new string('x', 59) + "\ud83d";
        Assert.Equal(["Alice"], ReviewText.NamesMentioned("for alice", [cut, "Alice"]));
        Assert.Equal(["Al\ude00"], ReviewText.NamesMentioned("for al\ud83d now", ["Al\ude00"]));
        Assert.Empty(ReviewText.NamesMentioned("\ud83d", ["Alice"]));
    }

    [Fact]
    public void TheEndsAreTheFirstAndLastSixCharacters()
    {
        (string first, string last) = ReviewText.Ends(Address);
        Assert.Equal(Address[..6], first);
        Assert.Equal(Address[^6..], last);
        Assert.Equal(("abc", "abc"), ReviewText.Ends("abc")); // too short for two ends
        Assert.Equal(("", ""), ReviewText.Ends(null));
    }

    [Fact]
    public void SendNowNamesTheAmountAndTheEndsOfTheAddress()
    {
        string name = ReviewText.SendNowName("0.25 XMR", Address, 1);
        Assert.Equal($"Send now. 0.25 XMR to the address starting {Address[..6]} and ending {Address[^6..]}.", name);
        Assert.DoesNotContain("—", name, StringComparison.Ordinal);
    }

    [Fact]
    public void SendNowForSeveralRecipientsSaysHowMany()
    {
        Assert.Equal("Send now. 0.45 XMR to 2 recipients.", ReviewText.SendNowName("0.45 XMR", string.Empty, 2));
    }

    [Theory]
    [InlineData(null, "Address", "Send now")]
    [InlineData("", "Address", "Send now")]
    [InlineData("1 XMR", "", "Send now. 1 XMR.")]
    public void SendNowWithoutWhatItNeedsStaysShort(string? amount, string address, string expected)
    {
        string a = address.Length == 0 ? string.Empty : Address;
        Assert.Equal(expected, ReviewText.SendNowName(amount, a, 1));
    }

    [Theory]
    [InlineData("Pay Mira, invoice 12", "Mira")]
    [InlineData("pay MIRA", "Mira")]
    [InlineData("Pay Míra", "Mira")]
    [InlineData("Mira", "Mira")]
    [InlineData("(Mira)", "Mira")]
    [InlineData("Order for Mira.", "Mira")]
    public void AWholeWordOfAContactNameIsMentioned(string words, string expected) =>
        Assert.Equal([expected], ReviewText.NamesMentioned(words, ["Mira", "Juno's Prints"]));

    [Theory]
    [InlineData("Miranda's invoice")]
    [InlineData("Admiral")]
    [InlineData("Mira2")]
    [InlineData("Order 4471")]
    [InlineData("")]
    [InlineData(null)]
    public void PartOfAWordIsNotAMention(string? words) =>
        Assert.Empty(ReviewText.NamesMentioned(words, ["Mira"]));

    [Fact]
    public void EveryNameIsSaidOnceInTheOrderOfTheContacts()
    {
        Assert.Equal(["Mira", "Juno's Prints"], ReviewText.NamesMentioned("Juno's Prints and Mira, Mira again", ["Mira", "Juno's Prints"]));
    }

    [Fact]
    public void ABlankNameIsNeverMentioned() =>
        Assert.Empty(ReviewText.NamesMentioned("anything at all", ["", "   "]));

    [Fact]
    public void TheMentionSentenceNamesTheContact()
    {
        Assert.Equal("This request mentions Alice, but the address is not the one saved for Alice.", ReviewText.MentionWarning(["Alice"]));
        Assert.Equal("This request mentions Alice and Bob, but the address is not the one saved for Alice or Bob.", ReviewText.MentionWarning(["Alice", "Bob"]));
        Assert.Equal("This request mentions Alice, Bob and Cy, but the address is not the one saved for Alice, Bob or Cy.", ReviewText.MentionWarning(["Alice", "Bob", "Cy"]));
        Assert.Equal(string.Empty, ReviewText.MentionWarning([]));
    }
}
