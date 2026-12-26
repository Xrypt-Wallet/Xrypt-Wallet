using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>Covers bridges that settings.json lost (AppSettings.BridgesUnknown): unknown bridges stay unknown over every
/// later save and start, whether or not Settings were reviewed, until a choice is saved.</summary>
public sealed class LostBridgesTests : IDisposable
{
    private const string Damaged = """{ "UseBuiltInTor": true, "TorBridgeMode": "custom", "TorBridges": ["obfs4 192.0.2.1:443""";

    /// <summary>What Xrypt 1.1.0 left when the window closed during the review.</summary>
    private const string OlderStub = """{ "WindowWidth": 900, "ConnectedBrowsers": [], "ReviewPending": "settings.json is damaged, so its choices are unknown." }""";

    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-lost-").FullName;

    private string SettingsFile => Path.Combine(_dir, "settings.json");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private AppSettings Start(string? json = null)
    {
        if (json is not null)
        {
            File.WriteAllText(SettingsFile, json);
        }

        return AppSettings.LoadForStart(SettingsFile, vaultExists: true);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(Damaged)]
    [InlineData(OlderStub)]
    public void LostBridgesStayUnknownUntilTheyAreChosen(string? json)
    {
        AppSettings settings = Start(json);
        for (int i = 0; i < 3; i++)
        {
            Assert.True(settings is { NeedsReview: true, BridgesUnknown: true });
            settings.WindowWidth = 900 + i; // the window closes and its size is saved
            settings.Save(SettingsFile);
            settings = Start();
        }

        settings.UseBuiltInTor = true;
        settings.SaveReviewed(SettingsFile); // the review does not say whether bridges are wanted
        for (int i = 0; i < 3; i++)
        {
            Assert.True(settings is { NeedsReview: false, BridgesUnknown: true });
            settings.Save(SettingsFile);
            settings = Start();
        }

        settings.BridgesUnknown = false; // chosen in the bridge panel
        settings.Save(SettingsFile);
        Assert.DoesNotContain("BridgesUnknown", File.ReadAllText(SettingsFile), StringComparison.Ordinal);
        Assert.False(Start().BridgesUnknown);
    }

    /// <summary>A file that was only held open is read whole at the next start.</summary>
    [Fact]
    public void BridgesInAFileThatWasOnlyHeldOpenAreKnownAgain()
    {
        File.WriteAllText(SettingsFile, """{ "UseBuiltInTor": true, "ProxyAddress": "", "TorBridgeMode": "obfs4", "TorBridges": [] }""");
        AppSettings settings;
        using (new FileStream(SettingsFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            settings = Start();
        }

        Assert.True(settings.BridgesUnknown);
        settings.Save(SettingsFile);
        Assert.True(Start() is { NeedsReview: true, BridgesUnknown: false, TorBridgeMode: "obfs4" });
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("\"no\"", true)]
    [InlineData("null", true)]
    [InlineData("false", false)]
    public void OnlyFalseEndsTheMarker(string value, bool unknown) =>
        Assert.Equal(unknown, Start($$"""{ "UseBuiltInTor": true, "ProxyAddress": "", "TorBridgeMode": "", "BridgesUnknown": {{value}} }""").BridgesUnknown);

    /// <summary>A review that leaves bridges in place needs no second choice, since Tor cannot start without them.</summary>
    [Fact]
    public void AReviewThatKeepsBridgesEndsIt()
    {
        AppSettings settings = Start("""{ "UseBuiltInTor": true, "ProxyAddress": "", "TorBridgeMode": "custom", "TorBridges": ["192.0.2.30:9001", "obfs4 192.0.2.10:443"] }""");
        Assert.True(settings is { NeedsReview: true, BridgesUnknown: true });
        settings.SaveReviewed(SettingsFile);
        Assert.True(Start() is { NeedsReview: false, BridgesUnknown: false, TorBridgeMode: "custom", TorBridges.Count: 1 });
    }

    /// <summary>A review whose save fails has decided nothing, also about bridges the file held but Xrypt did not accept.</summary>
    [Fact]
    public void AFailedSaveOfTheReviewKeepsThemUnknown()
    {
        AppSettings settings = Start("""{ "UseBuiltInTor": true, "ProxyAddress": "", "TorBridgeMode": "custom", "TorBridges": ["192.0.2.30:9001", "obfs4 192.0.2.10:443"] }""");
        Directory.CreateDirectory(SettingsFile + ".tmp"); // no file can take this place
        Assert.ThrowsAny<Exception>(() => settings.SaveReviewed(SettingsFile));
        Assert.True(settings is { NeedsReview: true, BridgesUnknown: true, TorBridgeMode: "custom" });
    }

    /// <summary>A vault whose file is gone still counts through its copy, which the lock screen offers: lost settings then wait
    /// for review, and Tor for a bridge choice. With neither, this is a new install.</summary>
    [Fact]
    public void TheCopyOfAMissingVaultCountsAsAVault()
    {
        string vault = Path.Combine(_dir, "wallets.dat");
        Assert.True(AppServices.LoadSettings(SettingsFile, vault) is { NeedsReview: false, UseBuiltInTor: true });

        using (PinnedSecret password = PinnedSecret.FromPassword("lost-settings-1".ToCharArray()))
        {
            VaultStore.Create(vault, password, new WalletCredentials
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = "sample words",
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "secret",
            }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            VaultStore.Load(vault).OpenSession(password)!.Dispose(); // writes the copy
        }

        File.Delete(vault);
        Assert.True(VaultStore.IsMissingWithRecovery(vault));
        Assert.True(AppServices.LoadSettings(SettingsFile, vault) is { NeedsReview: true, BridgesUnknown: true, UseBuiltInTor: false });
    }

    [Fact]
    public void AnOlderFileWithoutBridgesHasNone() =>
        Assert.True(Start("""{ "UseBuiltInTor": true, "ProxyAddress": "" }""") is { NeedsReview: false, BridgesUnknown: false });
}
