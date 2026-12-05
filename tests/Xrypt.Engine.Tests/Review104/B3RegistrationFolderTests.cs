using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>B-3: on Linux and macOS, the folders that connecting a browser or registering monero: links has to create
/// are made owner-only, not with the umask's mode, while folders that already exist (the browsers' own, the desktop's
/// applications folder) keep their modes. Under the usual umask of 022 a plain CreateDirectory gives 0755, which these
/// tests would catch.</summary>
public class B3RegistrationFolderTests : IDisposable
{
    private const UnixFileMode Shared = (UnixFileMode)0b111_101_101; // 0755
    private const UnixFileMode GroupWritable = (UnixFileMode)0b111_111_101; // 0775

    private readonly string _home = Directory.CreateTempSubdirectory("xrt-b3-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_home, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void MissingFoldersBelowHomeAreOwnerOnly()
    {
        string hosts = Path.Combine(_home, ".mozilla", "native-messaging-hosts");
        OwnerOnlyFolders.CreateMissing(hosts, _home);
        Assert.True(Directory.Exists(hosts));
        if (OperatingSystem.IsWindows())
        {
            return; // no modes there
        }

        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(hosts));
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(_home, ".mozilla")));
    }

    [Fact]
    public void ExistingFoldersKeepTheirModes()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string share = Path.Combine(_home, ".local", "share");
        Directory.CreateDirectory(share);
        File.SetUnixFileMode(Path.Combine(_home, ".local"), Shared);
        File.SetUnixFileMode(share, GroupWritable);

        string applications = Path.Combine(share, "applications");
        OwnerOnlyFolders.CreateMissing(applications, _home);
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(applications));
        Assert.Equal(GroupWritable, File.GetUnixFileMode(share));
        Assert.Equal(Shared, File.GetUnixFileMode(Path.Combine(_home, ".local")));

        // Asked again for a folder that exists, nothing changes, unlike RestrictedFiles.EnsureDirectory.
        File.SetUnixFileMode(applications, Shared);
        OwnerOnlyFolders.CreateMissing(applications, _home);
        Assert.Equal(Shared, File.GetUnixFileMode(applications));
    }

    [Fact]
    public void RegistrationsCreateOnlyTheMissingFoldersOwnerOnly()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // the folders below are the Linux ones, and monero: links are registered on Linux only
        }

        string config = Path.Combine(_home, ".config");
        string chrome = Path.Combine(config, "google-chrome");
        Directory.CreateDirectory(chrome);
        File.SetUnixFileMode(config, Shared);
        File.SetUnixFileMode(chrome, Shared); // Chrome's own folder, there before Xrypt
        var paths = new BrowserPaths(_home, config, Path.Combine(_home, ".local", "share"), Path.Combine(_home, "local", "Xrypt"));
        string exe = Path.Combine(_home, "app", "Xrypt");

        BrowserRegistration.Register(CompanionBrowser.Chrome, exe, paths, null);
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(chrome, "NativeMessagingHosts")));
        Assert.Equal(Shared, File.GetUnixFileMode(chrome));
        Assert.Equal(Shared, File.GetUnixFileMode(config));

        BrowserRegistration.Register(CompanionBrowser.Firefox, exe, paths, null);
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(_home, ".mozilla")));
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(_home, ".mozilla", "native-messaging-hosts")));

        MoneroLinkRegistration.Register(exe, paths, null);
        foreach (string folder in new[] { ".local", Path.Combine(".local", "share"), Path.Combine(".local", "share", "applications") })
        {
            Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(_home, folder)));
        }

        Assert.Equal(Shared, File.GetUnixFileMode(config)); // mimeapps.list was written into it, its mode unchanged
    }
}
