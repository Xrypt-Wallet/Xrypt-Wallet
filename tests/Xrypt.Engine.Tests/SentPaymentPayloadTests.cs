using System.Text;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that the proof key and recipients of each sent payment are kept in the vault, because the wallet file
/// holding them is shredded at lock and the key cannot be recomputed from the seed. Every wallet of every slot
/// writes the field whatever it holds, so the field reveals nothing about which password is real.
/// </summary>
public sealed class SentPaymentPayloadTests : IDisposable
{
    private static readonly string TxA = new('a', 64);
    private static readonly string TxB = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static readonly string KeyA = new('c', 64);
    private const string AddressA = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";
    private const string AddressB = "8BnERTpvL5MbCLtj5n9No7J5oE5hHiB3tVCK5cjSvCsYWD2WRJLFuWeKTLiXo5QJqt2ZwUaLy2Vh1Ad51K7FNgqcHgjW85o";

    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrtpay_{Guid.NewGuid():N}.dat");
    private static readonly VaultCipher.Argon2Parameters Light = new(19_456, 2, 1);

    public void Dispose()
    {
        try { File.Delete(_path); } catch (IOException) { }
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static SentPayment Payment(bool needsCheck = false) => new()
    {
        TxKey = KeyA,
        Destinations = { new SentDestination { Address = AddressA, Amount = 1_250_000_000_000 }, new SentDestination { Address = AddressB, Amount = 7 } },
        NeedsCheck = needsCheck,
        Account = 3,
    };

    private static JsonElement WalletJson(WalletProfile profile)
    {
        using JsonDocument doc = JsonDocument.Parse(SlotContent.Serialize(profile));
        return doc.RootElement.GetProperty("wallets")[0].Clone();
    }

    [Fact]
    public void SentPaymentsSurviveRoundTrip()
    {
        var wallet = new WalletCredentials { Mnemonic = "words" };
        Assert.True(wallet.RecordPayment(TxA, Payment(needsCheck: true)));

        WalletProfile back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out int version);

        Assert.Equal(SlotContent.CurrentVersion, version);
        SentPayment kept = Assert.Single(back.Wallets[0].Payments, p => p.Key == TxA).Value;
        Assert.Equal(KeyA, kept.TxKey);
        Assert.True(kept.NeedsCheck);
        Assert.Equal(3u, kept.Account);
        Assert.Equal(new[] { AddressA, AddressB }, kept.Destinations.Select(d => d.Address));
        Assert.Equal(new ulong[] { 1_250_000_000_000, 7 }, kept.Destinations.Select(d => d.Amount));
    }

    [Fact]
    public void PaymentsFieldHasOneShapeInEverySlot()
    {
        var real = new WalletCredentials { Mnemonic = "real" };
        real.RecordPayment(TxA, Payment());
        var decoy = new WalletCredentials { Mnemonic = "decoy" };

        JsonElement withPayments = WalletJson(WalletProfile.OfOne(real));
        JsonElement without = WalletJson(WalletProfile.OfOne(decoy));

        Assert.Contains("\"payments\":{}", Encoding.UTF8.GetString(SlotContent.Serialize(WalletProfile.OfOne(decoy))), StringComparison.Ordinal);
        Assert.Equal(withPayments.EnumerateObject().Select(p => p.Name), without.EnumerateObject().Select(p => p.Name));
        JsonElement record = withPayments.GetProperty("payments").GetProperty(TxA);
        Assert.Equal(new[] { "txKey", "destinations", "needsCheck", "account" }, record.EnumerateObject().Select(p => p.Name));
        Assert.Equal(new[] { "address", "amount" }, record.GetProperty("destinations")[0].EnumerateObject().Select(p => p.Name));
    }

    /// <summary>A record written by 1.1.0 names no account, and one without a known account has the same shape as any other.
    /// 1.1.0 skips the field when it reads a record of this version.</summary>
    [Fact]
    public void RecordWithoutAnAccountStaysUnknown()
    {
        byte[] old = Encoding.UTF8.GetBytes("{\"v\":1,\"wipeOther\":false,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"name\":\"W\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"payments\":{\"" + TxA
            + "\":{\"txKey\":\"" + KeyA + "\",\"destinations\":[],\"needsCheck\":true}}}],\"contacts\":[]}");

        WalletProfile profile = SlotContent.Deserialize(old, out _);

        Assert.True(profile.Wallets[0].Payments[TxA].NeedsCheck);
        Assert.Null(profile.Wallets[0].Payments[TxA].Account);
        Assert.False(WalletJson(profile).GetProperty("payments").GetProperty(TxA).TryGetProperty("account", out _)); // it does not grow
    }

    /// <summary>The time tells a payment the wallet must list from one that a raised restore height skips. A record without it
    /// does not grow, and a value that is no time counts as none.</summary>
    [Fact]
    public void TimeOfAPaymentIsKeptAndLeftOutWhenUnknown()
    {
        var wallet = new WalletCredentials { Mnemonic = "words" };
        SentPayment dated = Payment();
        dated.Time = 1_798_300_000;
        wallet.RecordPayment(TxA, dated);
        wallet.RecordPayment(TxB, Payment());

        WalletProfile profile = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _);

        Assert.Equal(1_798_300_000, profile.Wallets[0].Payments[TxA].Time);
        Assert.Null(profile.Wallets[0].Payments[TxB].Time);
        Assert.False(WalletJson(profile).GetProperty("payments").GetProperty(TxB).TryGetProperty("time", out _));
        foreach (string odd in new[] { "0", "-5", "253402300800", "9223372036854775807", "null" })
        {
            byte[] stored = Encoding.UTF8.GetBytes("{\"v\":1,\"wipeOther\":false,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"name\":\"W\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"payments\":{\"" + TxA
                + "\":{\"txKey\":\"" + KeyA + "\",\"destinations\":[],\"needsCheck\":true,\"time\":" + odd + "}}}],\"contacts\":[]}");
            SentPayment kept = SlotContent.Deserialize(stored, out _).Wallets[0].Payments[TxA];
            Assert.True(kept.NeedsCheck);
            Assert.Null(kept.Time);
        }
    }

    [Fact]
    public void PayloadWithoutPaymentsOpensWithNoneAndKeepsNotes()
    {
        byte[] old = Encoding.UTF8.GetBytes("{\"v\":1,\"wipeOther\":false,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"name\":\"W\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"notes\":{\"" + TxA + "\":\"rent\"},\"frozen\":[]}],\"contacts\":[]}");

        WalletProfile p = SlotContent.Deserialize(old, out int version);

        Assert.Equal(1, version);
        Assert.Empty(p.Wallets[0].Payments);
        Assert.Equal("rent", p.Wallets[0].TxNotes[TxA]);
    }

    [Fact]
    public void FileWithoutPaymentsFieldOpensAndThenSavesThem()
    {
        // A payload without any "payments" field, sealed directly into a slot.
        byte[] old = Encoding.UTF8.GetBytes("{\"v\":1,\"wipeOther\":false,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"name\":\"W\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"notes\":{\"" + TxA + "\":\"rent\"},\"frozen\":[]}],\"contacts\":[]}");
        VaultImage file = VaultImage.CreateEmpty(Light);
        using (PinnedSecret pw = Pw("before-payments-1"))
        {
            file.WriteSlot(1, pw, old);
        }

        File.WriteAllBytes(_path, file.Serialize());

        using (PinnedSecret pw = Pw("before-payments-1"))
        using (OpenVault s = VaultStore.Load(_path).OpenSession(pw)!)
        {
            Assert.Empty(s.Profile.Wallets[0].Payments);
            Assert.Equal("rent", s.Profile.Wallets[0].TxNotes[TxA]);
            Assert.True(s.Profile.Wallets[0].RecordPayment(TxB, Payment()));
            s.Save();
        }

        Assert.Equal(VaultImage.FileBytes, new FileInfo(_path).Length);
        using (PinnedSecret pw = Pw("before-payments-1"))
        using (OpenVault again = VaultStore.Load(_path).OpenSession(pw)!)
        {
            Assert.Equal(KeyA, again.Profile.Wallets[0].Payments[TxB].TxKey);
            Assert.Equal("rent", again.Profile.Wallets[0].TxNotes[TxA]);
        }
    }

    [Fact]
    public void DecoyKeepsShapeAndSizeWhileRealProfileStoresPayments()
    {
        using (PinnedSecret main = Pw("main-password-77"))
        using (PinnedSecret duress = Pw("duress-password-77"))
        {
            VaultStore.Create(_path, main, new WalletCredentials { Mnemonic = "real seed" }, duress, new WalletCredentials { Mnemonic = "decoy seed" }, Light);
        }

        long size = new FileInfo(_path).Length;
        using (PinnedSecret main = Pw("main-password-77"))
        using (OpenVault s = VaultStore.Load(_path).OpenSession(main)!)
        {
            for (int i = 0; i < 40; i++)
            {
                s.Profile.Wallets[0].RecordPayment(i.ToString("x64"), Payment());
            }

            s.Save();
        }

        Assert.Equal(size, new FileInfo(_path).Length);
        using (PinnedSecret main = Pw("main-password-77"))
        using (PinnedSecret duress = Pw("duress-password-77"))
        {
            VaultStore vault = VaultStore.Load(_path);
            WalletProfile real = vault.Unlock(main)!.Profile;
            WalletProfile decoy = vault.Unlock(duress)!.Profile;
            Assert.Equal(40, real.Wallets[0].Payments.Count);
            Assert.Empty(decoy.Wallets[0].Payments);
            Assert.Equal(WalletJson(real).EnumerateObject().Select(p => p.Name), WalletJson(decoy).EnumerateObject().Select(p => p.Name));
        }
    }

    [Fact]
    public void MalformedPaymentEntriesAreDropped()
    {
        string sixteen = string.Join(",", Enumerable.Range(0, 16).Select(i => "{\"address\":\"" + AddressA + "\",\"amount\":" + i + "}"));
        string junk = "{\"v\":1,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"payments\":{" +
                      "\"short\":{\"txKey\":\"" + KeyA + "\"}," +                                             // id is not a txid
                      "\"" + new string('1', 64) + "\":{\"txKey\":\"not hex at all\"}," +                     // key is not hex
                      "\"" + new string('2', 64) + "\":{\"txKey\":\"" + new string('d', 5000) + "\"}," +      // key is far too long
                      "\"" + new string('3', 64) + "\":{\"txKey\":\"\"}," +                                    // key is empty
                      "\"" + new string('4', 64) + "\":null," +
                      "\"" + new string('5', 64) + "\":{\"txKey\":\"" + KeyA + "\",\"destinations\":[" + sixteen + "]}," +
                      "\"" + new string('6', 64) + "\":{\"txKey\":\"" + new string('E', 200) + "\",\"destinations\":[{\"address\":\"\",\"amount\":1},null,{\"address\":\"" + new string('x', 300) + "\",\"amount\":2}]}" +
                      "}}],\"contacts\":[]}";

        WalletProfile p = SlotContent.Deserialize(Encoding.UTF8.GetBytes(junk), out _);
        Dictionary<string, SentPayment> payments = p.Wallets[0].Payments;

        Assert.Equal(new[] { new string('5', 64), new string('6', 64) }, payments.Keys);
        Assert.Equal(15, payments[new string('5', 64)].Destinations.Count);
        Assert.Equal(14UL, payments[new string('5', 64)].Destinations[^1].Amount);
        Assert.Equal(new string('e', 200), payments[new string('6', 64)].TxKey); // stored in lower case
        Assert.Empty(payments[new string('6', 64)].Destinations);
    }

    [Fact]
    public void DroppedDestinationNeverDisplacesAValidOne()
    {
        var destinations = new List<SentDestination?> { null, new() { Address = string.Empty, Amount = 1 }, new() { Address = new string('x', 300), Amount = 2 } };
        destinations.AddRange(Enumerable.Range(0, 15).Select(i => new SentDestination { Address = AddressA, Amount = (ulong)(100 + i) }));

        List<SentDestination> kept = SentPayment.CleanDestinations(destinations);

        Assert.Equal(Enumerable.Range(0, 15).Select(i => (ulong)(100 + i)), kept.Select(d => d.Amount));
    }

    [Fact]
    public void RecordPaymentAcceptsOnlyRpcFormsInLowerCase()
    {
        var wallet = new WalletCredentials();

        Assert.False(wallet.RecordPayment("not a txid", Payment()));
        Assert.False(wallet.RecordPayment(TxA, new SentPayment { TxKey = string.Empty }));
        Assert.True(wallet.RecordPayment(TxB.ToUpperInvariant(), new SentPayment { TxKey = KeyA.ToUpperInvariant() }));

        Assert.Equal(KeyA, Assert.Single(wallet.Payments, p => p.Key == TxB).Value.TxKey);
    }

    [Fact]
    public void CapDropsOldestButKeepsPaymentsAwaitingCheck()
    {
        var wallet = new WalletCredentials();
        string first = 0.ToString("x64");
        wallet.RecordPayment(first, new SentPayment { TxKey = KeyA, NeedsCheck = true });
        for (int i = 1; i <= WalletCredentials.MaxPayments + 5; i++)
        {
            wallet.RecordPayment(i.ToString("x64"), new SentPayment { TxKey = KeyA });
        }

        Assert.Equal(WalletCredentials.MaxPayments, wallet.Payments.Count);
        Assert.Contains(first, wallet.Payments.Keys); // awaiting a check, so never dropped
        Assert.DoesNotContain(1.ToString("x64"), wallet.Payments.Keys); // the oldest of the rest were dropped
        Assert.DoesNotContain(6.ToString("x64"), wallet.Payments.Keys);
        Assert.Contains(7.ToString("x64"), wallet.Payments.Keys);
        Assert.Equal((WalletCredentials.MaxPayments + 5).ToString("x64"), wallet.Payments.Keys.Last()); // order sent is preserved

        WalletProfile back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _);
        Assert.Equal(wallet.Payments.Keys, back.Wallets[0].Payments.Keys);
    }
}
