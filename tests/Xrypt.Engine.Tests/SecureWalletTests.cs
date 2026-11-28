using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Covers the secure wallet, a separate wallet derived from the open wallet's seed words and a passphrase typed at
/// each open and never stored. The passphrase and file password travel to wallet-rpc from pinned memory in the same
/// request a stored wallet would send, and kept files are written only to the chosen folder and open only with the
/// password derived from the passphrase.
/// </summary>
public class SecureWalletTests : IDisposable
{
    private const string Seed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";

    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private readonly string _folder = Directory.CreateTempSubdirectory("xrt-secure-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_folder, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private static WalletCredentials SecureSecrets() => new()
    {
        Name = "Savings",
        Kind = WalletKind.Seed,
        Network = MoneroNetwork.Stagenet,
        Mnemonic = Seed,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:9",
    };

    // The request.

    /// <summary>Checks that the passphrase reaches wallet-rpc exactly as a stored seed offset does, with quotes, a
    /// backslash, HTML characters, accents and an emoji escaped identically; otherwise the same words would restore a
    /// different wallet.</summary>
    [Fact]
    public void TypedRestoreMatchesStoredRequestBytes()
    {
        const string offset = "p\"a\\s<s>&'+`éß中\U0001F600 end";
        const string password = "8F3A0C";
        var stored = new { filename = "w", password, seed = Seed, restore_height = 1234UL, seed_offset = offset, autosave_current = true };
        using var typedPassword = new CharSecret(password);
        using var typedOffset = new CharSecret(offset);
        var typed = new { filename = "w", password = typedPassword, seed = Seed, restore_height = 1234UL, seed_offset = typedOffset, autosave_current = true };

        using var a = new SensitiveWriter();
        using var b = new SensitiveWriter();
        MoneroRpcClient.WriteRequest(a, "7", "restore_deterministic_wallet", stored);
        MoneroRpcClient.WriteRequest(b, "7", "restore_deterministic_wallet", typed);
        Assert.Equal(a.WrittenSpan.ToArray(), b.WrittenSpan.ToArray());

        var open = new { filename = "w", password };
        var typedOpen = new { filename = "w", password = typedPassword };
        using var c = new SensitiveWriter();
        using var d = new SensitiveWriter();
        MoneroRpcClient.WriteRequest(c, "8", "open_wallet", open);
        MoneroRpcClient.WriteRequest(d, "8", "open_wallet", typedOpen);
        Assert.Equal(c.WrittenSpan.ToArray(), d.WrittenSpan.ToArray());
    }

    /// <summary>Runs a full call to show that the typed restore sends what the string version sends, and that an
    /// error body that repeats the passphrase (which wallet-rpc does not do, though it could) keeps it out of anything
    /// shown or logged.</summary>
    [Fact]
    public async Task TypedRestoreKeepsPassphraseOutOfErrors()
    {
        using (var backend = new OneShotBackend("{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"result\":{\"address\":\"5abc\",\"seed\":\"" + Seed + "\"}}"))
        using (var rpc = new MoneroRpcClient(backend.Endpoint))
        using (var password = new CharSecret("8F3A"))
        using (var offset = new CharSecret("offset+1"))
        {
            await rpc.RestoreDeterministicWalletAsync("w", password, Seed, 5, offset);
            Assert.Equal(
                "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"restore_deterministic_wallet\",\"params\":{\"filename\":\"w\",\"password\":\"8F3A\",\"seed\":\"" + Seed +
                "\",\"restore_height\":5,\"seed_offset\":\"offset\\u002B1\",\"autosave_current\":true}}", Encoding.UTF8.GetString(backend.Body!));
        }

        using (var backend = new OneShotBackend("{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"error\":{\"code\":-1,\"message\":\"failed\"},\"params\":{\"seed_offset\":\"tangerine meadow\"}}"))
        using (var rpc = new MoneroRpcClient(backend.Endpoint))
        using (var password = new CharSecret("8F3A"))
        using (var offset = new CharSecret("tangerine meadow"))
        {
            MoneroRpcClient.MoneroRpcException ex = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(
                () => rpc.RestoreDeterministicWalletAsync("w", password, Seed, 5, offset));
            Assert.DoesNotContain("tangerine", ex.Diagnostics, StringComparison.Ordinal);
            Assert.DoesNotContain("tangerine", ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("tawny", ex.Diagnostics, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void CharSecretZeroesOnDispose()
    {
        var secret = new CharSecret("tangerine meadow");
        char[] held = (char[])typeof(CharSecret).GetField("_chars", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(secret)!;
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(held)); // allocated on the pinned heap
        secret.Dispose();
        Assert.True(held.AsSpan().IndexOfAnyExcept('\0') < 0, "the characters should be zeroed");
        Assert.Throws<ObjectDisposedException>(() => secret.Span.Length);
        Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<CharSecret>("\"x\""));

        using CharSecret random = CharSecret.RandomHex(24);
        Assert.Equal(48, random.Length);
        Assert.True(random.Span.ToArray().All(Uri.IsHexDigit));
    }

    /// <summary>Checks that a typed open never falls back on stored values: a stored seed offset or file password, an
    /// already zeroed passphrase, or a wallet without seed words is rejected before anything starts.</summary>
    [Fact]
    public async Task TypedOpenRejectsStoredSecretsEarly()
    {
        await using var proc = new MoneroProcessManager(Path.Combine(_folder, "no-such-wallet-rpc"));
        using var keys = new EnteredKeys(new CharSecret("tangerine meadow"), CharSecret.RandomHex(24));

        WalletCredentials withOffset = SecureSecrets();
        withOffset.SeedOffset = "stored";
        await Assert.ThrowsAsync<ArgumentException>(() => proc.StartFromSeedAsync(withOffset, keys));

        WalletCredentials withPassword = SecureSecrets();
        withPassword.EphemeralWalletPassword = "ABCD";
        await Assert.ThrowsAsync<ArgumentException>(() => proc.StartFromSeedAsync(withPassword, keys));

        WalletCredentials fromKeys = SecureSecrets();
        fromKeys.Kind = WalletKind.Keys;
        await Assert.ThrowsAsync<ArgumentException>(() => proc.StartFromSeedAsync(fromKeys, keys));

        using var files = new WalletFiles([1], [2], string.Empty);
        var spent = new EnteredKeys(new CharSecret("tangerine meadow"), CharSecret.RandomHex(24));
        spent.Dispose();
        await Assert.ThrowsAsync<ArgumentException>(() => proc.StartFromSeedAsync(SecureSecrets(), spent));
        await Assert.ThrowsAsync<ArgumentException>(() => proc.StartFromFilesAsync(SecureSecrets(), files, spent));
        Assert.Null(proc.SessionDirectory); // no process started and no folder created
    }

    // The passphrase.

    [Theory]
    [InlineData("", "")]
    [InlineData("tangerine", "")]
    [InlineData("tangerine", "tangerine")]
    [InlineData("tangerine", "Tangerine")]
    [InlineData(" tangerine", " tangerine")]
    [InlineData("tangerine ", "tangerine ")]
    [InlineData("café", "café")]
    public void TypedPassphraseUsesNewSeedRule(string first, string second) =>
        Assert.Equal(PassphrasePolicy.PassphraseProblem(first, second), PassphrasePolicy.PassphraseProblem(first.AsSpan(), second.AsSpan()));

    /// <summary>Checks that the file password depends on the passphrase as typed, the seed words (regardless of spacing
    /// and case) and the network. The same three inputs give the same password at every open and any change gives a
    /// different one, so files kept under one passphrase never open with another.</summary>
    [Fact]
    public void FilePasswordDependsOnPassphraseSeedAndNetwork()
    {
        KeptWalletFiles.KdfForTesting.Value = FastArgon;
        try
        {
            string Derive(string passphrase, string seed = Seed, MoneroNetwork network = MoneroNetwork.Stagenet)
            {
                using CharSecret password = KeptWalletFiles.DeriveFilePassword(passphrase, seed, network);
                Assert.Equal(64, password.Length);
                return new string(password.Span);
            }

            string first = Derive("tangerine meadow");
            Assert.Equal(first, Derive("tangerine meadow"));
            Assert.Equal(first, Derive("tangerine meadow", "  " + Seed.ToUpperInvariant().Replace(" ", "  \t", StringComparison.Ordinal) + "\n"));
            Assert.NotEqual(first, Derive("tangerine meadoww"));
            Assert.NotEqual(first, Derive("Tangerine meadow"));
            Assert.NotEqual(first, Derive("tangerine meadow", "abbey " + Seed));
            Assert.NotEqual(first, Derive("tangerine meadow", network: MoneroNetwork.Mainnet));
            Assert.NotEqual(Derive("café"), Derive("café")); // every character matters, as in the seed offset
            Assert.Throws<ArgumentException>(() => KeptWalletFiles.DeriveFilePassword(string.Empty, Seed, MoneroNetwork.Stagenet));
        }
        finally
        {
            KeptWalletFiles.KdfForTesting.Value = null;
        }

        Assert.Equal(VaultCipher.Argon2Parameters.Default, KeptWalletFiles.Kdf); // the same strength as the vault
    }

    // The kept folder.

    [Fact]
    public void KeptFilesRoundTripUnderTheirName()
    {
        string other = Path.Combine(_folder, "notes.txt");
        File.WriteAllText(other, "mine");
        DateTime otherTime = File.GetLastWriteTimeUtc(other);
        byte[] keys = Enumerable.Range(0, 3000).Select(i => (byte)i).ToArray();
        byte[] cache = Enumerable.Range(0, 70_000).Select(i => (byte)(i * 7)).ToArray();

        Assert.False(KeptWalletFiles.AnyKept(_folder, "Savings"));
        Assert.Null(KeptWalletFiles.Read(_folder, "Savings"));
        using (var files = new WalletFiles(keys.ToArray(), cache.ToArray(), "5abc"))
        {
            KeptWalletFiles.Write(_folder, "Savings", files);
        }

        Assert.Equal(new[] { "Savings", "Savings.keys", "notes.txt" }, Listing());
        using (WalletFiles back = KeptWalletFiles.Read(_folder, "Savings")!)
        {
            Assert.Equal(keys, back.Keys);
            Assert.Equal(cache, back.Cache);
            Assert.Equal(string.Empty, back.Address); // not recorded anywhere; it becomes known when the files open
            Assert.Equal(GC.MaxGeneration, GC.GetGeneration(back.Keys));
        }

        // A second write, as at the next close, replaces the files in place and leaves nothing else in the folder.
        byte[] newer = cache.Reverse().ToArray();
        using (var files = new WalletFiles(keys.ToArray(), newer.ToArray(), "5abc"))
        {
            KeptWalletFiles.Write(_folder, "Savings", files);
        }

        Assert.Equal(new[] { "Savings", "Savings.keys", "notes.txt" }, Listing());
        Assert.Equal(newer, File.ReadAllBytes(KeptWalletFiles.CachePath(_folder, "Savings")));
        Assert.Equal("mine", File.ReadAllText(other));
        Assert.Equal(otherTime, File.GetLastWriteTimeUtc(other));
        Assert.True(KeptWalletFiles.AnyKept(_folder, "Savings"));
        Assert.False(KeptWalletFiles.AnyKept(_folder, "Other"));
    }

    /// <summary>Checks the close of a secure wallet whose files are kept. An open wallet holds its keys file locked, as
    /// wallet-rpc does, so the wallet is stored and closed before its files are read, and they then reach the picked
    /// folder under the wallet's name.</summary>
    [Fact]
    public async Task ClosingWalletReleasesItsFilesForTheFolder()
    {
        string walletDir = Directory.CreateDirectory(Path.Combine(_folder, "session", "wallet")).FullName;
        string keysPath = Path.Combine(walletDir, "w.keys");
        byte[] keys = Enumerable.Range(0, 500).Select(i => (byte)i).ToArray();
        byte[] cache = Enumerable.Range(0, 9000).Select(i => (byte)(i * 3)).ToArray();
        File.WriteAllBytes(keysPath, keys);
        File.WriteAllBytes(Path.Combine(walletDir, "w"), cache);
        string kept = Directory.CreateDirectory(Path.Combine(_folder, "kept")).FullName;
        var steps = new List<string>();
        FileStream? walletLock = new(keysPath, FileMode.Open, FileAccess.Read, FileShare.None);
        try
        {
            await Assert.ThrowsAnyAsync<IOException>(() => File.ReadAllBytesAsync(keysPath)); // unreadable while open

            using WalletFiles files = await MoneroWalletService.TakeClosedFilesAsync(
                _ => { steps.Add("store"); return Task.CompletedTask; },
                _ => { steps.Add("address"); return Task.FromResult("5abc"); },
                _ =>
                {
                    steps.Add("close");
                    walletLock?.Dispose();
                    walletLock = null;
                    return Task.CompletedTask;
                },
                walletDir,
                (path, ct) => { steps.Add("read"); return File.ReadAllBytesAsync(path, ct); },
                CancellationToken.None);

            Assert.Equal(["store", "address", "close", "read", "read"], steps);
            Assert.Equal("5abc", files.Address);
            KeptWalletFiles.Write(kept, "Savings", files);
        }
        finally
        {
            walletLock?.Dispose();
        }

        Assert.Equal(["Savings", "Savings.keys"], Directory.EnumerateFileSystemEntries(kept).Select(p => Path.GetFileName(p)!).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(keys, File.ReadAllBytes(KeptWalletFiles.KeysPath(kept, "Savings")));
        Assert.Equal(cache, File.ReadAllBytes(KeptWalletFiles.CachePath(kept, "Savings")));
    }

    /// <summary>Checks that a failed write to the folder gives a reason the notice can show.</summary>
    [Fact]
    public void FailedWriteHasAReason()
    {
        using var files = new WalletFiles([1, 2, 3], [4, 5, 6], "5abc");
        Exception? missing = Record.Exception(() => KeptWalletFiles.Write(Path.Combine(_folder, "unplugged"), "Savings", files));
        Assert.NotNull(missing);
        Assert.Equal("the folder is not there anymore", KeptWalletFiles.WriteFailureText(missing!));
        Assert.Equal("this account may not write to that folder", KeptWalletFiles.WriteFailureText(new UnauthorizedAccessException("denied")));
        Assert.Equal("the drive is full", KeptWalletFiles.WriteFailureText(new IOException("full", unchecked((int)0x80070070))));
        Assert.Equal("the drive is not ready", KeptWalletFiles.WriteFailureText(new IOException("The device is not ready.", unchecked((int)0x80070015))));
        Assert.Equal(nameof(InvalidOperationException), KeptWalletFiles.WriteFailureText(new InvalidOperationException("x")));
        Assert.Empty(Directory.EnumerateFileSystemEntries(_folder));
    }

    /// <summary>Checks that the reason never repeats the message of the exception, which can name the full path of a
    /// staged file.</summary>
    [Fact]
    public void FailedWriteReasonNeverShowsThePath()
    {
        const string Path1 = @"D:\private folder\Savings.keys.tmp";
        var cases = new Exception[]
        {
            new IOException($"The process cannot access the file '{Path1}' because it is being used by another process.", unchecked((int)0x80070020)),
            new IOException($"The process cannot access the file '{Path1}' because another process has locked a portion of the file.", unchecked((int)0x80070021)),
            new IOException($"Writing through a symbolic link is not allowed ({Path1})."),
            new PathTooLongException($"The path '{Path1}' is too long."),
            new IOException($"Access to the path '{Path1}' is denied.", unchecked((int)0x80070005)),
        };

        foreach (Exception ex in cases)
        {
            string reason = KeptWalletFiles.WriteFailureText(ex);
            Assert.DoesNotContain("Savings", reason, StringComparison.Ordinal);
            Assert.DoesNotContain("folder\\", reason, StringComparison.Ordinal);
            Assert.DoesNotContain(ex.Message, reason, StringComparison.Ordinal);
        }

        Assert.Equal("another program is using one of its files", KeptWalletFiles.WriteFailureText(cases[0]));
        Assert.Equal("the folder could not be written", KeptWalletFiles.WriteFailureText(cases[2]));
    }

    /// <summary>Checks that the files of a closed wallet are read into pinned memory, which a collection cannot copy
    /// before they are zeroed.</summary>
    [Fact]
    public void SessionFilesAreReadIntoPinnedMemory()
    {
        string path = Path.Combine(_folder, "w.keys");
        File.WriteAllBytes(path, [7, 8, 9]);
        byte[] bytes = KeptWalletFiles.ReadPinned(path);
        Assert.Equal(new byte[] { 7, 8, 9 }, bytes);
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(bytes)); // on the pinned heap, not a new movable array
    }

    /// <summary>Checks that a take whose read failed after the wallet closed reads the files again on the next call,
    /// instead of storing a wallet its backend no longer has open.</summary>
    [Fact]
    public async Task TakeAfterFailedReadReadsAgain()
    {
        string walletDir = Directory.CreateDirectory(Path.Combine(_folder, "session", "wallet")).FullName;
        File.WriteAllBytes(Path.Combine(walletDir, "w.keys"), [1, 2]);
        File.WriteAllBytes(Path.Combine(walletDir, "w"), [3, 4, 5]);
        var steps = new List<string>();
        int reads = 0;
        var progress = new MoneroWalletService.TakeProgress();

        Task<WalletFiles> Take() => MoneroWalletService.TakeClosedFilesAsync(
            _ => { steps.Add("store"); return Task.CompletedTask; },
            _ => { steps.Add("address"); return Task.FromResult("5abc"); },
            _ => { steps.Add("close"); return Task.CompletedTask; },
            walletDir,
            (path, ct) =>
            {
                steps.Add("read");
                return ++reads == 1 ? throw new IOException("busy") : File.ReadAllBytesAsync(path, ct);
            },
            progress,
            CancellationToken.None);

        await Assert.ThrowsAsync<IOException>(Take);
        using WalletFiles files = await Take();

        Assert.Equal(["store", "address", "close", "read", "read", "read"], steps);
        Assert.Equal("5abc", files.Address);
        Assert.Equal(new byte[] { 3, 4, 5 }, files.Cache);
    }

    /// <summary>Checks that a close that failed is sent once more, and a second failure is passed over so the read
    /// decides whether the wallet closed.</summary>
    [Fact]
    public async Task TakeAfterFailedCloseClosesAgainThenReads()
    {
        string walletDir = Directory.CreateDirectory(Path.Combine(_folder, "session", "wallet")).FullName;
        File.WriteAllBytes(Path.Combine(walletDir, "w.keys"), [1, 2]);
        File.WriteAllBytes(Path.Combine(walletDir, "w"), [3, 4, 5]);
        var steps = new List<string>();
        var progress = new MoneroWalletService.TakeProgress();

        Task<WalletFiles> Take() => MoneroWalletService.TakeClosedFilesAsync(
            _ => { steps.Add("store"); return Task.CompletedTask; },
            _ => { steps.Add("address"); return Task.FromResult("5abc"); },
            _ => { steps.Add("close"); throw new TimeoutException(); },
            walletDir,
            (path, ct) => { steps.Add("read"); return File.ReadAllBytesAsync(path, ct); },
            progress,
            CancellationToken.None);

        await Assert.ThrowsAsync<TimeoutException>(Take);
        using WalletFiles files = await Take();

        Assert.Equal(["store", "address", "close", "close", "read", "read"], steps);
    }

    [Fact]
    public void ReadRejectsHalfPairOrLink()
    {
        File.WriteAllBytes(KeptWalletFiles.KeysPath(_folder, "Half"), [1, 2, 3]);
        Assert.Throws<InvalidDataException>(() => KeptWalletFiles.Read(_folder, "Half"));

        if (OperatingSystem.IsWindows())
        {
            return; // creating a symbolic link needs a privilege on this system
        }

        string target = Path.Combine(_folder, "elsewhere");
        File.WriteAllBytes(target, [9]);
        File.WriteAllBytes(KeptWalletFiles.KeysPath(_folder, "Linked"), [1]);
        File.CreateSymbolicLink(KeptWalletFiles.CachePath(_folder, "Linked"), target);
        Assert.Throws<IOException>(() => KeptWalletFiles.Read(_folder, "Linked"));
    }

    [Theory]
    [InlineData("Savings", true)]
    [InlineData("Rainy day 2", true)]
    [InlineData("café 中", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData(" Savings", false)]
    [InlineData("Savings.", false)]
    [InlineData("a/b", false)]
    [InlineData("a\\b", false)]
    [InlineData("a:b", false)]
    [InlineData("what?", false)]
    [InlineData("tab\there", false)]
    [InlineData("w.keys", false)]
    [InlineData("w.TMP", false)]
    [InlineData("w.prev", false)]
    [InlineData("CON", false)]
    [InlineData("nul.txt", false)]
    [InlineData("COM1", false)]
    [InlineData("COMA", true)]
    [InlineData("12345678901234567890123456789012345678901", false)]
    public void NameProblemAllowsPortableFileNamesOnly(string name, bool ok) =>
        Assert.Equal(ok, KeptWalletFiles.NameProblem(name) is null);

    /// <summary>Checks that the folder is never at or below a program folder (the vault folder or local program data
    /// with installed tools), wherever the path really leads, never a share or device path, and always an existing
    /// folder.</summary>
    [Fact]
    public void FolderProblemRejectsProgramFoldersAndShares()
    {
        string data = Path.Combine(_folder, "roaming", "Xrypt");
        string local = Path.Combine(_folder, "local", "Xrypt");
        Directory.CreateDirectory(Path.Combine(data, "logs"));
        Directory.CreateDirectory(Path.Combine(local, "monero-cli"));
        string[] own = [data, local];
        Assert.NotNull(KeptWalletFiles.FolderProblem(data, own));
        Assert.NotNull(KeptWalletFiles.FolderProblem(Path.Combine(data, "logs"), own));
        Assert.NotNull(KeptWalletFiles.FolderProblem(Path.Combine(local, "monero-cli"), own)); // %LOCALAPPDATA%\Xrypt is covered as well
        Assert.NotNull(KeptWalletFiles.FolderProblem(Path.Combine(data, "logs", "..", "logs"), own));
        Assert.NotNull(KeptWalletFiles.FolderProblem(Path.Combine(_folder, "gone"), own));
        Assert.NotNull(KeptWalletFiles.FolderProblem("relative", own));
        Assert.NotNull(KeptWalletFiles.FolderProblem("  ", own));
        Assert.Null(KeptWalletFiles.FolderProblem(_folder, own));
        Directory.CreateDirectory(Path.Combine(_folder, "roaming", "Xrypt2"));
        Assert.Null(KeptWalletFiles.FolderProblem(Path.Combine(_folder, "roaming", "Xrypt2"), own));

        // Shares and devices are rejected from their text alone, before anything is read from them.
        foreach (string share in new[] { @"\\server\share", "//server/share", @"\\?\UNC\server\share", @"\\.\pipe\x", @"\\?\GLOBALROOT\Device\x" })
        {
            Assert.True(KeptWalletFiles.IsNetworkPath(share), share);
            Assert.Equal(KeptWalletFiles.NotLocalText, KeptWalletFiles.FolderProblem(share, own));
        }

        Assert.False(KeptWalletFiles.IsNetworkPath(_folder));
        Assert.False(KeptWalletFiles.IsNetworkPath(@"\\?\C:\Data\me"));

        // A link (a junction on Windows) into the program folders is judged by its target.
        string link = Path.Combine(_folder, "looks-harmless");
        try
        {
            Directory.CreateSymbolicLink(link, Path.Combine(data, "logs"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows without the privilege to create one
        }

        Assert.NotNull(KeptWalletFiles.FolderProblem(link, own));
        Assert.NotNull(KeptWalletFiles.FolderProblem(Path.Combine(link, "."), own));
        string outer = Path.Combine(_folder, "outer");
        Directory.CreateSymbolicLink(outer, Path.Combine(_folder, "local"));
        Assert.NotNull(KeptWalletFiles.FolderProblem(Path.Combine(outer, "Xrypt", "monero-cli"), own)); // the link sits higher in the path
    }

    // Checks over the program's own code.

    private static string Root()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return dir;
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    /// <summary>Checks that every change a wallet screen saves goes through the single gate a secure wallet closes, so no
    /// label, note, frozen coin or payment of a secure wallet rewrites the vault. Any rewrite, even of the same profile,
    /// would change the file and reveal activity.</summary>
    [Fact]
    public void WalletScreensSaveThroughSecureGate()
    {
        string folder = Path.Combine(Root(), "src", "Xrypt.App", "ViewModels");
        foreach (string file in Directory.EnumerateFiles(folder, "WalletViewModel*.cs"))
        {
            int allowed = Path.GetFileName(file) == "WalletViewModel.Secure.cs" ? 1 : 0;
            int calls = File.ReadAllLines(file).Count(l => l.Contains("_profile.SaveAsync(", StringComparison.Ordinal));
            Assert.True(calls == allowed, $"{Path.GetFileName(file)} saves the profile directly {calls} time(s): use SaveProfileAsync");
        }
    }

    /// <summary>Checks that nothing about a secure wallet reaches the log, which both profiles share and which outlives the session.</summary>
    [Fact]
    public void SecureWalletWritesNothingToLog()
    {
        string root = Root();
        string[] files =
        [
            Path.Combine(root, "src", "Xrypt.App", "ViewModels", "WalletViewModel.Secure.cs"),
            Path.Combine(root, "src", "Xrypt.App", "ViewModels", "SecureWalletViewModel.cs"),
            Path.Combine(root, "src", "Xrypt.Engine", "Money", "KeptWalletFiles.cs"),
            Path.Combine(root, "src", "Xrypt.Engine", "Money", "EnteredKeys.cs"),
            Path.Combine(root, "src", "Xrypt.Engine", "Memory", "CharSecret.cs"),
        ];
        foreach (string file in files)
        {
            Assert.True(File.Exists(file), file);
            Assert.DoesNotContain(File.ReadAllLines(file), l => l.Contains("Log.", StringComparison.Ordinal));
        }
    }

    private string[] Listing() =>
        Directory.EnumerateFileSystemEntries(_folder).Select(p => Path.GetFileName(p)!).Order(StringComparer.Ordinal).ToArray();

    /// <summary>Runs a loopback HTTP server for one request, which records the body and answers with <c>json</c>.</summary>
    private sealed class OneShotBackend : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _serve;

        public OneShotBackend(string json)
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
            _serve = Task.Run(() => ServeAsync(json));
        }

        public Uri Endpoint { get; }

        public byte[]? Body { get; private set; }

        private async Task ServeAsync(string json)
        {
            using TcpClient client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
            using NetworkStream stream = client.GetStream();
            var raw = new List<byte>();
            byte[] chunk = new byte[8192];
            int headEnd = -1;
            int length = 0;
            while (true)
            {
                int read = await stream.ReadAsync(chunk).ConfigureAwait(false);
                if (read == 0)
                {
                    return;
                }

                raw.AddRange(chunk.AsSpan(0, read).ToArray());
                if (headEnd < 0)
                {
                    string text = Encoding.ASCII.GetString(raw.ToArray());
                    headEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (headEnd >= 0)
                    {
                        string line = text[..headEnd].Split("\r\n").First(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                        length = int.Parse(line["Content-Length:".Length..].Trim(), CultureInfo.InvariantCulture);
                        headEnd += 4;
                    }
                }

                if (headEnd >= 0 && raw.Count - headEnd >= length)
                {
                    break;
                }
            }

            Body = raw.Skip(headEnd).Take(length).ToArray();
            byte[] payload = Encoding.UTF8.GetBytes(json);
            byte[] head = Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture,
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n"));
            await stream.WriteAsync(head).ConfigureAwait(false);
            await stream.WriteAsync(payload).ConfigureAwait(false);
        }

        public void Dispose()
        {
            _listener.Stop();
            try { _serve.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        }
    }
}
