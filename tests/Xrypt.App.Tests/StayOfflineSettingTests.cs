using Xunit;

namespace Xrypt.App.Tests;

/// <summary>Covers the No connection choice in settings.json (AppSettings.StayOffline): off for a new or older file, kept
/// next to the route of before, and on when its value cannot be read, so a computer meant to stay offline never connects
/// because of a damaged file.</summary>
public sealed class StayOfflineSettingTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-off-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private AppSettings Load(string json)
    {
        string path = Path.Combine(_dir, "settings.json");
        File.WriteAllText(path, json);
        return AppSettings.Load(path);
    }

    [Fact]
    public void ANewOrOlderFileConnects()
    {
        Assert.False(AppSettings.Load(Path.Combine(_dir, "none.json")).StayOffline);
        Assert.False(Load("""{ "UseBuiltInTor": true, "ProxyAddress": "" }""").StayOffline);
    }

    [Fact]
    public void TheChoiceIsKeptNextToTheRouteOfBefore()
    {
        AppSettings loaded = Load("""{ "UseBuiltInTor": true, "ProxyAddress": "127.0.0.1:9150", "StayOffline": true }""");
        Assert.True(loaded.Save(Path.Combine(_dir, "settings.json")));
        AppSettings again = AppSettings.Load(Path.Combine(_dir, "settings.json"));
        Assert.True(again is { StayOffline: true, UseBuiltInTor: true, ProxyAddress: "127.0.0.1:9150" });
    }

    [Fact]
    public void AValueThatCannotBeReadStaysOffline() =>
        Assert.True(Load("""{ "UseBuiltInTor": true, "ProxyAddress": "", "StayOffline": "maybe" }""").StayOffline);
}
