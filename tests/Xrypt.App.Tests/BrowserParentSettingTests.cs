using System.Text.RegularExpressions;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>Covers the settings.json switch of the native host's parent check (AppSettings.BrowserParentCheck): on by
/// default, kept as the file says across a save, and changed by nothing in the program.</summary>
public sealed class BrowserParentSettingTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-bpc-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void TheHostReadsTheNameTheAppWrites() =>
        Assert.Equal(nameof(AppSettings.BrowserParentCheck), BrowserParent.SettingName);

    [Fact]
    public void TheCheckIsOnByDefaultAndAfterASave()
    {
        Assert.True(new AppSettings().BrowserParentCheck);
        string path = Path.Combine(_dir, "settings.json");
        Assert.True(AppSettings.Load(path).BrowserParentCheck); // no file

        File.WriteAllText(path, """{ "UseBuiltInTor": true, "ProxyAddress": "" }""");
        AppSettings loaded = AppSettings.Load(path);
        Assert.True(loaded.BrowserParentCheck);
        Assert.True(loaded.Save(path));
        Assert.True(BrowserParent.IsRequired(path));
    }

    [Fact]
    public void TheValueTheFileGaveIsWrittenBack()
    {
        // The end-to-end runs edit the file before the app reads it; every later save of the app keeps it off.
        string path = Path.Combine(_dir, "settings.json");
        File.WriteAllText(path, """{ "UseBuiltInTor": true, "ProxyAddress": "", "BrowserParentCheck": false }""");
        AppSettings loaded = AppSettings.Load(path);
        Assert.False(loaded.BrowserParentCheck);
        loaded.ConnectedBrowsers.Add("chrome");
        Assert.True(loaded.Save(path));
        Assert.False(BrowserParent.IsRequired(path));
    }

    /// <summary>No code of the program assigns the switch: only the settings loader (by reflection, from the file) sets it,
    /// so no companion request, Browser link message or screen can turn the check off. A new assignment fails here.</summary>
    [Fact]
    public void NothingInTheProgramAssignsTheSwitch()
    {
        string src = Path.Combine(RepoRoot(), "src");
        var assignments = new List<string>();
        var write = new Regex(@"BrowserParentCheck\s*(=(?!=)|\?\?=)|nameof\(\s*AppSettings\.BrowserParentCheck\s*\)", RegexOptions.CultureInvariant);
        foreach (string file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                || file.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                continue;
            }

            string[] lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                if (write.IsMatch(lines[i]) && !lines[i].Contains("public bool BrowserParentCheck { get; set; } = true;", StringComparison.Ordinal))
                {
                    assignments.Add($"{Path.GetRelativePath(src, file)}:{i + 1}: {lines[i].Trim()}");
                }
            }
        }

        Assert.Empty(assignments);
    }

    /// <summary>The companion protocol carries no field that names a setting: a request that tries is refused or loses the
    /// field when it is parsed, so it never reaches the app with it.</summary>
    [Theory]
    [InlineData("status")]
    [InlineData("show")]
    [InlineData("pay")]
    [InlineData("receive")]
    [InlineData("copy")]
    [InlineData("settings")]
    [InlineData("set")]
    public void NoCompanionRequestCarriesTheSwitch(string type)
    {
        byte[] line = System.Text.Encoding.UTF8.GetBytes(
            $$$"""{"v":1,"id":"q","type":"{{{type}}}","BrowserParentCheck":false,"settings":{"BrowserParentCheck":false}}""");
        CompanionRequest? request = CompanionProtocol.Parse(line, CompanionCaller.Chrome, out _);
        if (request is not null)
        {
            Assert.DoesNotContain("BrowserParentCheck", System.Text.Encoding.UTF8.GetString(CompanionProtocol.Serialize(request)), StringComparison.Ordinal);
        }
    }

    private static string RepoRoot()
    {
        for (DirectoryInfo? d = new(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            if (File.Exists(Path.Combine(d.FullName, "Xrypt.sln")))
            {
                return d.FullName;
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above " + AppContext.BaseDirectory);
    }
}
