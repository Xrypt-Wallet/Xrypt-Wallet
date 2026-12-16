using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

public sealed class Desktop109Tests
{
    [Fact]
    public void RequiredRpcCollectionsRejectNullAndOptionalCollectionsStillAcceptIt()
    {
        var context = new NullabilityInfoContext();
        int required = 0;
        foreach (Type type in typeof(GetAddressResult).Assembly.GetExportedTypes()
                     .Where(t => t.Namespace == typeof(GetAddressResult).Namespace))
        {
            foreach (PropertyInfo property in type.GetProperties())
            {
                if (!property.PropertyType.IsGenericType || property.PropertyType.GetGenericTypeDefinition() != typeof(List<>)
                    || property.GetCustomAttribute<JsonPropertyNameAttribute>() is not { } field)
                {
                    continue;
                }

                string json = "{\"" + field.Name + "\":null}";
                object? Parse() => JsonSerializer.Deserialize(json, type, MoneroRpcClient.ResponseJson);
                if (context.Create(property).WriteState == NullabilityState.NotNull)
                {
                    required++;
                    Assert.Throws<JsonException>(() => Parse());
                }
                else
                {
                    Assert.Null(property.GetValue(Parse()));
                }
            }
        }

        Assert.True(required >= 16);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("--untrusted-daemon")]
    [InlineData(" --proxy")]
    public void ConfigValuesCannotBecomeFlags(string value)
    {
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["--proxy", value]));
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["--daemon-address", value]));
    }

    [Fact]
    public void WalletAndRingDbArePrivateInsideTheSession()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string root = Directory.CreateTempSubdirectory("xrypt-mode-").FullName;
        try
        {
            var (wallet, ringDb) = MoneroProcessManager.CreateDataDirectories(root);
            const UnixFileMode Owner = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Assert.Equal(Owner, File.GetUnixFileMode(wallet));
            Assert.Equal(Owner, File.GetUnixFileMode(ringDb));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void DisplayShowsBothNamesWithoutChangingTheCanonicalOrigin()
    {
        string origin = CompanionProtocol.NormalizeOrigin("https://bücher.example")!;
        Assert.Equal("https://xn--bcher-kva.example", origin);
        Assert.Equal("xn--bcher-kva.example (bücher.example)", CompanionProtocol.SiteForDisplay(origin));
        string mixed = CompanionProtocol.NormalizeOrigin("https://aβ.example")!;
        Assert.Empty(CompanionProtocol.SiteForDisplay(mixed));
        Assert.Null(CompanionProtocol.Parse(Encoding.UTF8.GetBytes(
            $$"""{"v":1,"id":"q","type":"receive","origin":"{{mixed}}"}"""), CompanionCaller.Chrome, out var error));
        Assert.Contains("mixes alphabets", error!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void NewPasswordFloorIsFair()
    {
        Assert.Equal(StrengthLevel.Fair, PasswordStrength.MinimumAccepted);
        Assert.True(PasswordStrength.Evaluate("hqzbwmte").level < PasswordStrength.MinimumAccepted);
        Assert.True(PasswordStrength.Evaluate("hqzbwmte7391").level >= PasswordStrength.MinimumAccepted);
    }

    [Fact]
    public void OnlyKnownFlagsCanStandAlone()
    {
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["--proxy"]));
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["--unknown"]));
        Assert.Equal("proxy=[::1]:9050\nuntrusted-daemon=1\n", Encoding.ASCII.GetString(
            MoneroProcessManager.ConfigFileLines(["--proxy", "[::1]:9050", "--untrusted-daemon"])));
    }

    [Theory]
    [InlineData(8)]
    [InlineData(20)]
    [InlineData(262208)]
    [InlineData(300000)]
    [InlineData(VaultImage.FileBytes - 1)]
    public void ChangesToParametersSaltsCiphertextOrChecksumAreDamage(int offset)
    {
        byte[] bytes = VaultImage.CreateEmpty(VaultCipher.Argon2Parameters.Default).Serialize();
        bytes[offset] ^= 1;
        Assert.Contains("damaged", Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(bytes)).Message, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(bytes[..^1]));
    }

    [Fact]
    public void BoundReadsBeforeAllocating()
    {
        string path = Path.GetTempFileName();
        try
        {
            Assert.Throws<InvalidDataException>(() => VaultImage.ReadFile(path));
            File.WriteAllText(path, "abcd");
            Assert.Equal("abcd", RestrictedFiles.ReadBoundedText(path, 4));
            Assert.Throws<IOException>(() => RestrictedFiles.ReadBoundedText(path, 3));
            using (FileStream file = File.OpenWrite(path))
            {
                file.SetLength(2L * 1024 * 1024 * 1024);
            }

            Assert.Throws<InvalidDataException>(() => VaultImage.ReadFile(path));
            Assert.Throws<IOException>(() => RestrictedFiles.ReadBoundedText(path, 4096));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task HttpsSwitchRequiresTheCertificateLaunchPath()
    {
        using var rpc = new MoneroRpcClient(new Uri("http://127.0.0.1:1/"));
        foreach (string url in new[] { "https://node.example.org:18089", " HTTPS://node.example.org:18089 " })
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => rpc.SetDaemonAsync(url, trusted: false));
        }
    }

    [Fact]
    public void ServiceHasNoSingleStepSend() => Assert.Null(typeof(MoneroWalletService).GetMethod("SendAsync"));
}
