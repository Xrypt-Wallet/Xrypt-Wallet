using System.Buffers;
using System.Collections;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.TextFormatting;
using Avalonia.Threading;
using SkiaSharp;
using Xrypt.App;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks what a hidden secret, a lock, a sleep and a screen that is left leave behind in the program's memory.</summary>
internal static partial class Program
{
    private const string LeftPassword = "left-in-memory-1";

    private static Action? Collected;

    private static void CheckWhatIsLeftInMemory()
    {
        var any = new Window();
        any.Show();
        DrawnText.ForCheck = (Avalonia.Rendering.Composition.ElementComposition.GetElementVisual(any)!.Compositor, () => AvaloniaHeadlessPlatform.ForceRenderTimerTick(), () => Collected?.Invoke());
        any.Close();
        try
        {
            CheckDrawnTextIsCleared();
            CheckHiddenSecretsLeaveThePools();
            CheckEachWayOutClears();
            CheckLockAndSleepLeaveNoSecrets();
            CheckSleepDuringALock();
            CheckVaultCreationLeavesNoSecrets();
            CheckRemovedWalletIsOverwritten();
            CheckLockClearsEveryPasswordField();
        }
        finally
        {
            DrawnText.ForCheck = null;
        }
    }

    // ------------------------------------------------------------------ the shared pools

    /// <summary>Returns every array the shared pool of <typeparamref name="T"/> holds, those kept for other threads included.
    /// Renting them would show only what this thread is given.</summary>
    private static List<T[]> PooledArrays<T>()
    {
        var found = new List<T[]>();
        var seen = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var open = new Queue<object>([ArrayPool<T>.Shared]);
        while (open.TryDequeue(out object? o))
        {
            if (o is T[] array)
            {
                found.Add(array);
                continue;
            }

            Type type = o.GetType();
            if (type.IsPrimitive || type.IsPointer || o is string or Delegate or Type or Thread or WeakReference || (!type.IsValueType && !seen.Add(o)))
            {
                continue;
            }

            if (o is IEnumerable items && !(type.IsArray && type.GetElementType()!.IsPrimitive))
            {
                foreach (object? item in items)
                {
                    if (item is not null)
                    {
                        open.Enqueue(item);
                    }
                }
            }

            foreach (FieldInfo field in type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
            {
                if (!type.IsArray && !field.FieldType.IsPrimitive && !field.FieldType.IsPointer && field.GetValue(o) is { } value)
                {
                    open.Enqueue(value);
                }
            }
        }

        return found;
    }

    /// <summary>Returns the glyph numbers of <paramref name="text"/> in the font that seeds and keys are shown in.</summary>
    private static ushort[] Glyphs(string text, FontFamily family)
    {
        if (!FontManager.Current.TryGetGlyphTypeface(new Typeface(family), out GlyphTypeface? face))
        {
            throw new InvalidOperationException("No glyphs for " + family);
        }

        return [.. text.Select(c => face.CharacterToGlyphMap[c])];
    }

    /// <summary>Returns the arrays that the texts of <paramref name="window"/> were shaped into, whole. An array from the pool is
    /// longer than its text, and what an earlier text left there stays behind the end.</summary>
    private static IEnumerable<object> ArraysInUse(Window window) =>
        from visual in Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window)
        let layout = visual switch { TextBlock t => t.TextLayout, Avalonia.Controls.Presenters.TextPresenter p => p.TextLayout, _ => null }
        where layout is not null
        from run in layout.TextLines.SelectMany(l => l.TextRuns).OfType<ShapedTextRun>()
        let storage = typeof(ShapedBuffer).GetFields(BindingFlags.Instance | BindingFlags.NonPublic).Select(f => f.GetValue(run.ShapedBuffer))
            .FirstOrDefault(v => v?.GetType().GetGenericArguments().Any(a => a.Name == "GlyphStorage") == true)
        where storage is not null
        let item = storage.GetType().GetProperty("Item")!.GetValue(storage)!
        from array in item.GetType().GetProperties().Where(p => p.PropertyType.IsArray).Select(p => p.GetValue(item))
        select array;

    /// <summary>Lists the parts of the texts, twelve letters of a key or a word of a seed, whose glyphs the pools still hold, or an
    /// array that a text of <paramref name="window"/> uses.</summary>
    private static string LeftBehind(Window window, FontFamily family, params string[] texts)
    {
        List<object> used = [.. ArraysInUse(window)];
        if (used.Count == 0)
        {
            return "(no text of the window was looked at)";
        }

        return Holding([.. used.OfType<ushort[]>(), .. used.OfType<GlyphInfo[]>().Select(a => a.Select(g => g.GlyphIndex).ToArray())], family, texts)
            + InThePools(family, texts);
    }

    private static string InThePools(FontFamily family, params string[] texts) =>
        Holding([.. PooledArrays<ushort>(), .. PooledArrays<GlyphInfo>().Select(a => a.Select(g => g.GlyphIndex).ToArray())], family, texts);

    private static string Holding(List<ushort[]> numbers, FontFamily family, string[] texts)
    {
        IEnumerable<string> parts = texts.SelectMany(t => t.Contains(' ')
            ? t.Split(' ').Where(w => w.Length >= 5)
            : Enumerable.Range(0, Math.Max(1, t.Length - 11)).Select(i => t.Substring(i, Math.Min(12, t.Length))));
        return string.Join(", ", parts.Distinct().Where(p =>
        {
            ushort[] run = Glyphs(p, family);
            return numbers.Exists(a => a.AsSpan().IndexOf(run) >= 0);
        }));
    }

    /// <summary>Checks that <see cref="DrawnText.Clear"/> empties the shared pool of every type that drawing a text uses, and that
    /// it is the pools that keep a drawn text: without it a key that has left the screen is found there.</summary>
    private static void CheckDrawnTextIsCleared()
    {
        static bool Emptied<T>(T mark) where T : unmanaged
        {
            T[][] rented = [.. Enumerable.Range(0, 5).Select(i => ArrayPool<T>.Shared.Rent(16 << (i * 2)))];
            foreach (T[] array in rented)
            {
                Array.Fill(array, mark);
                ArrayPool<T>.Shared.Return(array);
            }

            bool there = PooledArrays<T>().Any(a => a.Contains(mark));
            DrawnText.Clear();
            return there && !PooledArrays<T>().Any(a => a.Contains(mark));
        }

        var kept = new List<string>();
        void Try<T>(T mark) where T : unmanaged
        {
            if (!Emptied(mark))
            {
                kept.Add(typeof(T).Name);
            }
        }

        Try<ushort>(0xF1F1);
        Try(new GlyphInfo(0xF1F1, 7, 8.5));
        Try(new SKRect(1.25f, 2.25f, 3.25f, 4.25f));
        Try(-123.456789);
        Try(-0x12345678);
        Try('\uF1F1');

        // The shaper keeps one buffer for every text, and reports only the text it shaped last. That has to be the long filler.
        HarfBuzzSharp.Buffer? buffer = Assembly.Load("Avalonia.HarfBuzz").GetTypes()
            .SelectMany(t => t.GetFields(BindingFlags.Static | BindingFlags.NonPublic)).Where(f => f.FieldType == typeof(HarfBuzzSharp.Buffer))
            .Select(f => f.GetValue(null) as HarfBuzzSharp.Buffer).FirstOrDefault();
        if (buffer is null || buffer.Length < DrawnText.Longest || buffer.GlyphInfos.DistinctBy(g => g.Codepoint).Count() != 1)
        {
            kept.Add("the shaper's buffer");
        }

        string key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var text = new TextBlock { Text = key, Classes = { "mono" } };
        var window = new Window { Content = text, Width = 900, Height = 200 };
        window.Show();
        Settle();
        FontFamily family = text.FontFamily;
        text.Text = string.Empty;
        string before = InThePools(family, key);
        DrawnText.Clear();
        string after = InThePools(family, key);
        window.Close();
        Expect(kept.Count == 0 && before.Length > 0 && after.Length == 0,
            "Drawn text ok: a key that left the screen is in the shared pools until they are cleared, and in none of them afterwards.",
            $"Drawn text: pools not cleared=[{string.Join(", ", kept)}], in the pools before={before.Length > 0}, after='{after}'");
    }

    /// <summary>Checks that hiding the seed and the keys, masking a shown password and dropping a created seed clear what drawing
    /// them left, with nothing else happening on the screen.</summary>
    private static void CheckHiddenSecretsLeaveThePools()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        (string seed, string viewKey, string spendKey) = (LeftSeed(), LeftKey(), LeftKey());
        Window window = ShowWallet(vm);
        ShowSecrets(vm, seed, viewKey, spendKey);
        Settle();
        FontFamily family = Find<TextBlock>(window, "Manage.SpendKey").FontFamily;
        bool shown = Find<TextBlock>(window, "Manage.SpendKey") is { IsEffectivelyVisible: true, Text: var drawn } && drawn == spendKey;
        vm.HideSecretsCommand.Execute(null);
        Settle();
        if (!shown || LeftBehind(window, family, seed, viewKey, spendKey) is { Length: > 0 })
        {
            failed.Add($"Manage: shown={shown}, left='{LeftBehind(window, family, seed, viewKey, spendKey)}'");
        }

        window.Close();

        string decoy = LeftSeed();
        var create = new CreateWalletViewModel { EnableDuress = true, DuressSeedGenerated = true, DuressMnemonic = decoy };
        foreach ((string word, int i) in seed.Split(' ').Select((w, i) => (w, i)))
        {
            create.RealSeedWords.Add(new SeedWord(i + 1, word));
        }

        create.RealSeedGenerated = true;
        create.RealMnemonic = seed;
        window = new Window { Content = new Xrypt.App.Views.CreateWalletView { DataContext = create }, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        shown = Find<TextBlock>(window, "Create.DecoySeed") is { Text: var decoyDrawn } && decoyDrawn == decoy;
        create.CreateNewReal = false;
        create.CreateNewDuress = false;
        Settle();
        if (!shown || LeftBehind(window, family, seed, decoy) is { Length: > 0 })
        {
            failed.Add($"Create: shown={shown}, left='{LeftBehind(window, family, seed, decoy)}'");
        }

        window.Close();

        string password = LeftKey();
        var box = new SecretTextBox { PasswordChar = '\u2022', Secret = new SecretText(), Classes = { "mono" } };
        window = new Window { Content = box, Width = 900, Height = 120 };
        window.Show();
        Settle();
        box.Secret.Set(password);
        box.RevealPassword = true;
        Settle();
        shown = box.Text == password;
        FontFamily boxFamily = box.FontFamily;
        box.Secret.Clear(); // as a submit or a lock does, which masks the field again and draws nothing in its place
        Settle();
        if (!shown || box.RevealPassword || InThePools(boxFamily, password) is { Length: > 0 })
        {
            failed.Add($"password field: shown={shown}, left='{InThePools(boxFamily, password)}'");
        }

        window.Close();
        Expect(failed.Count == 0,
            "Hidden secrets ok: once the seed and keys, a created seed or a shown password are hidden, no pool holds a word or a part of them.",
            "Hidden secrets: " + string.Join("; ", failed));
    }

    /// <summary>Puts a mark into the shared pools, in an array longer than any text of a screen takes, and returns whether
    /// <paramref name="act"/> has them cleared.</summary>
    private static bool ClearsThePools(Action act)
    {
        Settle(); // nothing asked for earlier clears them
        MarkThePools();
        bool marked = IsMarked();
        act();
        Settle();
        return marked && !IsMarked();
    }

    private static void MarkThePools()
    {
        ushort[] array = ArrayPool<ushort>.Shared.Rent(DrawnText.Longest / 2);
        Array.Fill(array, (ushort)0xF1F2);
        ArrayPool<ushort>.Shared.Return(array);
    }

    private static bool IsMarked() => PooledArrays<ushort>().Any(a => a.Contains((ushort)0xF1F2));

    /// <summary>Checks the clearing that no secret on the screen asks for: a screen that is left, an Add wallet screen that is
    /// scrubbed, the frame after a clearing, and the collections once Add wallet is left, a vault is created and a wallet that
    /// showed nothing has locked.</summary>
    private static void CheckEachWayOutClears()
    {
        var failed = new List<string>();
        void Must(bool ok, string what)
        {
            if (!ok)
            {
                failed.Add(what);
            }
        }

        // Without a vault, whatever an earlier check left: with one, the password is asked for first.
        AppServices app = AppServices.Instance;
        string vaultPath = app.VaultPath;
        app.VaultPath = Path.Combine(Path.GetTempPath(), "xrypt-no-vault-" + Guid.NewGuid().ToString("N"), "wallets.dat");
        var shell = new MainWindowViewModel(new UnlockViewModel());
        Must(ClearsThePools(() => shell.OpenSettingsCommand.Execute(null)) && shell.Current is SettingsViewModel, "a screen that is left");
        app.VaultPath = vaultPath;

        // The frame drawn before still held arrays, which come back to the pools after the first clearing.
        Must(ClearsThePools(() =>
        {
            DrawnText.ClearSoon();
            Dispatcher.UIThread.RunJobs(DispatcherPriority.Send);
            Must(!IsMarked(), "the clearing before the next layout");
            MarkThePools();
        }), "the clearing after the next frame");

        ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
        profile.Start();
        var add = new AddWalletViewModel(profile);
        Must(ClearsThePools(add.ScrubForLock), "Add wallet at a lock");
        Must(Collects(add.Leave), "the collection after Add wallet");

        string path = Path.Combine(Directory.CreateTempSubdirectory("xrt-left-").FullName, "wallets.dat");
        var create = new CreateWalletViewModel { VaultPathForCheck = path };
        var made = new WalletCredentials { Network = MoneroNetwork.Stagenet, Mnemonic = LeftSeed(), RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:9", EphemeralWalletPassword = LeftKey(), Address = "5" };
        Must(Collects(() => Run(create.SealVaultAsync(made, null, LeftPassword.ToCharArray(), null), 120)), "the collection after a vault is created");

        (OpenVault session, WeakReference locked) = LockWithNothingShown(path);
        bool collected = false;
        Collected = () => collected |= Closed(session) && !locked.IsAlive;
        PumpUntil(() => Closed(session), 30);
        Settle();
        Collected = null;
        Must(collected, "the collection after the lock of a wallet that showed nothing");
        Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);

        Expect(failed.Count == 0, "Every way out ok: a screen that is left, Add wallet, a created vault and a lock clear the memory of drawn texts, whatever was shown.",
            "Not cleared: " + string.Join("; ", failed));

        static bool Collects(Action act)
        {
            Settle();
            bool collected = false;
            Collected = () => collected = true;
            act();
            Settle();
            Collected = null;
            return collected;
        }
    }

    /// <summary>Opens the vault and tells the lock. Nothing here keeps the profile once it has returned.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (OpenVault Session, WeakReference Profile) LockWithNothingShown(string path)
    {
        OpenVault session = LeftSession(path);
        var profile = new ProfileViewModel(session);
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.AttachProfile(profile);
        Settle();
        shell.LockForSystem();
        return (session, new WeakReference(profile));
    }

    // ------------------------------------------------------------------ lock and sleep

    private static string LeftKey() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    private static string LeftSeed() => string.Join(' ', Enumerable.Range(0, 25).Select(_ => LeftKey()[..7]));

    private static void ShowSecrets(WalletViewModel vm, string seed, string viewKey, string spendKey)
    {
        vm.OpenManageCommand.Execute(null);
        vm.ManageSection = 2;
        vm.RevealedMnemonic = seed;
        vm.RevealedViewKey = viewKey;
        vm.RevealedSpendKey = spendKey;
        vm.SecretsShown = true;
    }

    private static string LeftVault(string seed, string filePassword)
    {
        string path = Path.Combine(Directory.CreateTempSubdirectory("xrt-left-").FullName, "wallets.dat");
        using PinnedSecret pw = PinnedSecret.FromPassword(LeftPassword.ToCharArray());
        VaultStore.Create(path, pw,
            new WalletCredentials { Network = MoneroNetwork.Stagenet, Mnemonic = seed, RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:9", EphemeralWalletPassword = filePassword },
            argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
        return path;
    }

    private static OpenVault LeftSession(string path)
    {
        using PinnedSecret pw = PinnedSecret.FromPassword(LeftPassword.ToCharArray());
        return VaultStore.Load(path).OpenSession(pw)!;
    }

    private static bool Overwritten(params string[] texts) => Array.TrueForAll(texts, t => t.Length > 0 && t.All(c => c == '\0'));

    private static bool Closed(OpenVault session)
    {
        try
        {
            _ = session.RoomLeft();
            return false;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
    }

    /// <summary>Returns the drawn form of <paramref name="text"/> that the renderer holds until it has drawn a frame without it.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference[] DrawnRuns(TextBlock text) => [.. text.TextLayout.TextLines
        .SelectMany(l => l.TextRuns).OfType<ShapedTextRun>()
        .Select(r => typeof(GlyphRun).GetProperty("PlatformImpl", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(r.GlyphRun)!)
        .Select(held => new WeakReference(held.GetType().GetInterfaces().First(i => i.GetProperty("Item") is not null).GetProperty("Item")!.GetValue(held)))];

    /// <summary>Checks a lock and a sleep with the seed and the keys on the screen. Afterwards no pool holds a part of what was
    /// drawn, the renderer has let go of the frame that showed it, the seed and the file password of the profile are overwritten, and the vault still holds them. A sleep has done all
    /// of that when it returns, with no turn of the UI thread after it. The collection of a lock runs once the lock has ended, when
    /// nothing holds the profile any more, and so takes it.</summary>
    private static void CheckLockAndSleepLeaveNoSecrets()
    {
        var failed = new List<string>();
        foreach (bool sleep in new[] { false, true })
        {
            (string seed, string filePassword, string viewKey, string spendKey) = (LeftSeed(), LeftKey(), LeftKey(), LeftKey());
            string path = LeftVault(seed, filePassword);
            Locked locked = LockWithSecretsShown(path, sleep, viewKey, spendKey);
            bool collected = sleep;
            if (!sleep)
            {
                Collected = () => collected |= Closed(locked.Session) && !locked.Profile.IsAlive;
                PumpUntil(() => Closed(locked.Session), 30);
                Settle();
                Collected = null;
            }

            bool frameGone = !Array.Exists(locked.Frame, f => f.IsAlive); // before anything here collects
            string left = locked.Shown ? LeftBehind(locked.Window, locked.Family, seed, viewKey, spendKey) : "(never shown)";
            bool overwritten = Overwritten(locked.Held), closed = Closed(locked.Session);
            Settle();
            locked.Window.Close();
            Settle();
            using (OpenVault again = LeftSession(path))
            {
                WalletCredentials stored = again.Profile.Wallets[0];
                bool whole = stored.Mnemonic == seed && stored.EphemeralWalletPassword == filePassword;
                if (left.Length > 0 || !overwritten || !closed || !frameGone || !whole || !collected)
                {
                    failed.Add($"{(sleep ? "sleep" : "lock")}: left='{left}', overwritten={overwritten}, session closed={closed}, frame gone={frameGone}, vault whole={whole}, profile collected={collected}");
                }
            }

            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }

        Expect(failed.Count == 0,
            "Lock and sleep ok: with the seed and keys shown, both leave no drawn part of them in the pools and overwrite the profile's own texts, the sleep before it is answered, and the vault keeps its wallets.",
            "Lock and sleep: " + string.Join("; ", failed));
    }

    private sealed record Locked(Window Window, OpenVault Session, WeakReference Profile, string[] Held, WeakReference[] Frame, FontFamily Family, bool Shown);

    /// <summary>Opens the vault in a window, shows its secrets and tells the lock or the sleep. Nothing here keeps the profile once
    /// it has returned.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Locked LockWithSecretsShown(string path, bool sleep, string viewKey, string spendKey)
    {
        OpenVault session = LeftSession(path);
        var profile = new ProfileViewModel(session);
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        shell.AttachProfile(profile);
        Settle();
        WalletCredentials wallet = session.Profile.Wallets[0];
        ShowSecrets(profile.Active!, wallet.Mnemonic, viewKey, spendKey);
        Settle();
        TextBlock drawn = Find<TextBlock>(window, "Manage.SpendKey");
        WeakReference[] frame = DrawnRuns(drawn);
        bool shown = drawn.IsEffectivelyVisible && drawn.Text == spendKey && frame.Length > 0;
        var locked = new Locked(window, session, new WeakReference(profile), [wallet.Mnemonic, wallet.EphemeralWalletPassword], frame, drawn.FontFamily, shown);
        if (sleep)
        {
            shell.LockForSleep();
        }
        else
        {
            shell.LockForSystem();
        }

        return locked;
    }

    /// <summary>Checks that a sleep told while a lock still finishes, here one that waits for a payment being broadcast, zeroes the
    /// key and overwrites the wallets' secrets before it returns. The lock itself has taken the shown seed and keys off the wallet's
    /// screen at once, however long the rest takes.</summary>
    private static void CheckSleepDuringALock()
    {
        string path = LeftVault(LeftSeed(), LeftKey());
        OpenVault session = LeftSession(path);
        var profile = new ProfileViewModel(session);
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.AttachProfile(profile);
        WalletViewModel wallet = profile.Active!;
        string[] held = [session.Profile.Wallets[0].Mnemonic, session.Profile.Wallets[0].EphemeralWalletPassword];
        wallet.RelayingForCheck(true);
        ShowSecrets(wallet, LeftSeed(), LeftKey(), LeftKey());
        shell.LockForSystem();
        bool hidden = wallet is { SecretsShown: false, RevealedMnemonic.Length: 0, RevealedSpendKey.Length: 0 };
        PumpUntil(() => false, 1);
        bool stillLocking = !Closed(session) && !Overwritten(held);
        shell.LockForSleep();
        bool done = Closed(session) && Overwritten(held);
        wallet.RelayingForCheck(false);
        bool ends = PumpUntil(() => wallet.IsDisposedForCheck, 30);
        Settle();
        shell.LockForSleep(); // the lock has ended, and there is nothing left to do
        Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        Expect(hidden && stillLocking && done && ends,
            "Sleep during a lock ok: the key is zeroed and the wallets' secrets are overwritten before the sleep is answered, and the lock finishes.",
            $"Sleep during a lock: seed and keys hidden at once={hidden}, still locking before={stillLocking}, done when answered={done}, lock finished={ends}");
    }

    // ------------------------------------------------------------------ a created vault, a removed wallet, the password fields

    /// <summary>Checks that the seeds, passphrases and file passwords a vault was made from are overwritten once it is written, and
    /// that both passwords open what was sealed.</summary>
    private static void CheckVaultCreationLeavesNoSecrets()
    {
        string path = Path.Combine(Directory.CreateTempSubdirectory("xrt-left-").FullName, "wallets.dat");
        (string seed, string decoySeed) = (LeftSeed(), LeftSeed());
        static WalletCredentials Made(string mnemonic) => new() { Mnemonic = new string(mnemonic.AsSpan()), SeedOffset = LeftKey(), EphemeralWalletPassword = LeftKey(), Address = "5" };
        WalletCredentials main = Made(seed), decoy = Made(decoySeed);
        decoy.Address = "6";
        string[] held = [main.Mnemonic, main.SeedOffset, main.EphemeralWalletPassword, decoy.Mnemonic, decoy.SeedOffset, decoy.EphemeralWalletPassword];
        var create = new CreateWalletViewModel { VaultPathForCheck = path };
        IntPtr[] made = [.. held.Select(Address)];
        bool stayed = false;
        VaultStore.BeforeCreatePlacedForTesting.Value = _ => stayed = held.Select(Address).SequenceEqual(made); // after both key derivations
        Run(create.SealVaultAsync(main, decoy, LeftPassword.ToCharArray(), "left-in-memory-2".ToCharArray()), 120);
        VaultStore.BeforeCreatePlacedForTesting.Value = null;
        bool overwritten = Overwritten(held);
        using OpenVault opened = LeftSession(path);
        using PinnedSecret second = PinnedSecret.FromPassword("left-in-memory-2".ToCharArray());
        using OpenVault openedDecoy = VaultStore.Load(path).OpenSession(second)!;
        bool whole = opened.Profile.Wallets[0].Mnemonic == seed && openedDecoy.Profile.Wallets[0].Mnemonic == decoySeed;
        Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        Expect(stayed && overwritten && whole,
            "Created vault ok: the texts it was made from are never moved, which would leave a copy, and are overwritten, and both passwords open their wallet.",
            $"Created vault: stayed in place={stayed}, overwritten={overwritten}, both open={whole}");
    }

    private static IntPtr Address(string text)
    {
        GCHandle held = GCHandle.Alloc(text, GCHandleType.Pinned);
        IntPtr at = held.AddrOfPinnedObject();
        held.Free();
        return at;
    }

    /// <summary>Checks that removing a wallet overwrites its texts and nothing of the others: not the wallet that stays, and not the
    /// seed of an open secure wallet made from the removed one. That seed is overwritten as the secure wallet closes, at a lock and
    /// at a sleep, and the stored wallet that another one was made from keeps its own, which the next save writes.</summary>
    private static void CheckRemovedWalletIsOverwritten()
    {
        var failed = new List<string>();
        foreach (string end in new[] { "closed", "lock", "sleep", "sleep during a lock", "lock during a close", "sleep during a close" })
        {
            ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
            profile.Start();
            profile.PasswordCheckForCheck = _ => true;
            WalletCredentials stays = profile.Profile.Wallets[0], goes = profile.Profile.Wallets.First(w => w.Name == "Reserve");
            WalletCredentials ofRemoved = SecureSecretsFor(stays), ofStored = SecureSecretsFor(stays);
            (string seed, string kept) = (LeftSeed(), LeftSeed());
            (goes.Mnemonic, goes.EphemeralWalletPassword, goes.SeedOffset, stays.Mnemonic) = (seed, LeftKey(), LeftKey(), kept);
            (ofRemoved.Mnemonic, ofStored.Mnemonic) = (goes.Mnemonic, stays.Mnemonic);
            string[] own = [goes.Mnemonic, goes.SeedOffset, goes.EphemeralWalletPassword];
            string before = new(seed.AsSpan()), keptBefore = new(kept.AsSpan());
            foreach (WalletCredentials secure in new[] { ofRemoved, ofStored })
            {
                profile.OpenSessionWallet(secure, new SecureWalletSession(SecureKeys(), null, null, secure.Name, stays.Name), startBackend: false);
            }

            Task<string?> removed = profile.RemoveAsync(goes.Id, "any".ToCharArray());
            Run(removed);
            if (removed.Result is not null || !Overwritten(own) || ofRemoved.Mnemonic != before || ofStored.Mnemonic != keptBefore || stays.Mnemonic != keptBefore)
            {
                failed.Add($"removal: removed={removed.Result is null}, own overwritten={Overwritten(own)}, secure wallets' seeds whole={ofRemoved.Mnemonic == before}/{ofStored.Mnemonic == keptBefore}, " +
                    $"other wallet whole={stays.Mnemonic == keptBefore}");
            }

            string[] held = [ofRemoved.Mnemonic, ofStored.Mnemonic];
            WalletViewModel shown = profile.Active!;
            Task? locking = null, closing = null;
            bool underWay = true;
            switch (end)
            {
                case "closed":
                    Run(profile.CloseSessionWalletAsync(ofRemoved.Id));
                    Run(profile.CloseSessionWalletAsync(ofStored.Id));
                    break;
                case "lock":
                    Run(profile.LockAsync());
                    break;
                case "sleep":
                    profile.StopForSleep();
                    break;
                case "lock during a close":
                case "sleep during a close":
                    shown.RelayingForCheck(true); // the close waits for a payment being broadcast
                    closing = profile.CloseSessionWalletAsync(shown.WalletId);
                    if (end.StartsWith("lock", StringComparison.Ordinal))
                    {
                        Run(profile.LockAsync());
                    }
                    else
                    {
                        profile.StopForSleep();
                    }

                    underWay = !closing.IsCompleted;
                    break;
                default:
                    shown.RelayingForCheck(true); // the lock waits for a payment being broadcast
                    locking = profile.LockAsync();
                    profile.StopForSleep();
                    break;
            }

            if (!Overwritten(held) || stays.Mnemonic != keptBefore || !underWay)
            {
                failed.Add($"{end}: close under way={underWay}, secure wallets' seeds overwritten={Overwritten(held)}, the stored wallet's whole={stays.Mnemonic == keptBefore}");
            }

            shown.RelayingForCheck(false);
            Run(closing ?? Task.CompletedTask, 60);
            Run(locking ?? profile.LockAsync(), 60);
        }

        // The same while the backend of the removed wallet still takes its time to end.
        foreach (string end in new[] { "lock", "sleep" })
        {
            ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
            profile.Start();
            profile.PasswordCheckForCheck = _ => true;
            WalletCredentials goes = profile.Profile.Wallets.First(w => w.Name == "Reserve");
            (goes.Mnemonic, goes.EphemeralWalletPassword, goes.SeedOffset) = (LeftSeed(), LeftKey(), LeftKey());
            string[] own = [goes.Mnemonic, goes.SeedOffset, goes.EphemeralWalletPassword];
            var ending = new TaskCompletionSource();
            WalletViewModel screen = WalletViewModel.ForPreview(profile, goes);
            screen.ShowStartingForCheck(ending.Task);
            profile.OpenForPreview(screen);
            Task<string?> removed = profile.RemoveAsync(goes.Id, "any".ToCharArray());
            bool underWay = PumpUntil(() => screen.IsDisposedForCheck, 30) && !removed.IsCompleted && !Overwritten(own);
            if (end == "lock")
            {
                Run(profile.LockAsync());
            }
            else
            {
                profile.StopForSleep();
            }

            if (!underWay || !Overwritten(own))
            {
                failed.Add($"{end} during a removal: under way={underWay}, overwritten={Overwritten(own)}");
            }

            ending.SetResult();
            Run(removed, 60);
            Run(profile.LockAsync(), 60);
        }

        Expect(failed.Count == 0, "Removed wallet ok: its own texts are overwritten, and what another wallet uses stays until that one closes, locks or sleeps.",
            "Removed wallet: " + string.Join("; ", failed));
    }

    /// <summary>Checks that a lock empties every password field of the program, whichever screen it is on: the lock the shell is told
    /// of, at once, and the lock of a profile by itself.</summary>
    private static void CheckLockClearsEveryPasswordField()
    {
        var typed = new SecretText();
        typed.Set("typed on some screen");
        new MainWindowViewModel(new UnlockViewModel()).LockForSystem();
        bool byTheShell = typed.IsEmpty;
        typed.Set("typed on some screen");
        Run(ProfileViewModel.ForPreview(SampleProfile()).LockAsync());
        Settle();
        Expect(byTheShell && typed.IsEmpty, "Password fields at a lock ok: every one is emptied, on any screen.",
            $"Password fields at a lock: emptied by the shell={byTheShell}, by the profile={typed.IsEmpty}");
    }

    // ------------------------------------------------------------------ screens that are left, and a refused password

    /// <summary>Checks that the seed check of the create screen does not start once the screen was left. The node's height is asked
    /// first, which can take seconds, and a lock or a sleep in that time has ended the backends already. The check would start
    /// with looking for monero-wallet-rpc, which is not there, so its message tells that it started.</summary>
    private static void CheckSeedCheckEndsWithItsScreen()
    {
        AppSettings settings = AppServices.Instance.Settings;
        (bool offline, bool tor, string rpc) = (settings.StayOffline, settings.UseBuiltInTor, settings.WalletRpcBinaryPath);
        var failed = new List<string>();
        try
        {
            (settings.StayOffline, settings.UseBuiltInTor) = (false, false);
            settings.WalletRpcBinaryPath = Path.Combine(Path.GetTempPath(), "no-such-dir", "monero-wallet-rpc");
            foreach (string what in new[] { "nothing", "lock", "sleep" })
            {
                var height = new TaskCompletionSource<(ulong, bool)>();
                var vm = new CreateWalletViewModel
                {
                    TipProbeForChecks = _ => height.Task,
                    VaultPathForCheck = Path.Combine(Path.GetTempPath(), "no-such-dir", "wallets.dat"),
                    NetworkIndex = 0,
                    DaemonAddress = "http://127.0.0.1:9",
                    CreateNewReal = false,
                    RestoreMode = 1,
                    RestoreHeightText = "3000000",
                    EnableDuress = false,
                };
                vm.RealMnemonic = SampleSeed;
                vm.MainPassword.Set("granite-otter-lantern-41");
                vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
                var shell = new MainWindowViewModel(vm);
                Task pressed = vm.CreateCommand.ExecuteAsync(null);
                bool waiting = vm.Busy && !pressed.IsCompleted;
                if (what == "lock")
                {
                    shell.LockForSystem();
                }
                else if (what == "sleep")
                {
                    shell.LockForSleep();
                }

                height.SetResult((3_300_000, false));
                Run(pressed, 60);
                bool started = vm.Error.Contains("monero-wallet-rpc", StringComparison.Ordinal);
                if (!waiting || started != (what == "nothing"))
                {
                    failed.Add($"{what}: waited for the height={waiting}, check started={started} ('{vm.Error}')");
                }
            }
        }
        finally
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.WalletRpcBinaryPath) = (offline, tor, rpc);
        }

        Expect(failed.Count == 0, "Seed check ok: it does not start after a lock or a sleep took the screen while the node was asked for its height.",
            "Seed check: " + string.Join("; ", failed));
    }

    /// <summary>Checks that after a refused password the field takes the typing again, without a click or the Tab key, on the lock
    /// screen and on the Settings gate.</summary>
    private static void CheckTypingGoesOnAfterARefusal()
    {
        string path = LeftVault(LeftSeed(), LeftKey());
        AppServices app = AppServices.Instance;
        string saved = app.VaultPath;
        var failed = new List<string>();
        try
        {
            app.VaultPath = path;
            var unlock = new UnlockViewModel(guard: GuardAfter(0, Slowdown.Standard));
            var gate = new SettingsGateViewModel(path, guard: GuardAfter(0, Slowdown.Standard));
            foreach ((string name, Control view, SecretText typed, Func<Task> submit, Func<string> error) in new (string, Control, SecretText, Func<Task>, Func<string>)[]
                     {
                         ("lock screen", new Xrypt.App.Views.UnlockView { DataContext = unlock }, unlock.Password, () => unlock.UnlockCommand.ExecuteAsync(null), () => unlock.Error),
                         ("Settings gate", new Xrypt.App.Views.SettingsGateView { DataContext = gate }, gate.Password, () => gate.OpenCommand.ExecuteAsync(null), () => gate.Error),
                     })
            {
                var window = new Window { Content = view, Width = 1080, Height = 760 };
                window.Show();
                Settle();
                foreach (int round in new[] { 1, 2 })
                {
                    foreach (char c in "wrong-" + round)
                    {
                        window.KeyTextInput(c.ToString());
                    }

                    int arrived = typed.Length;
                    Run(submit(), 60);
                    Settle();
                    if (arrived != 7 || error() != "Wrong password.")
                    {
                        failed.Add($"{name}, try {round}: {arrived} of 7 characters arrived, message '{error()}'");
                    }
                }

                window.Close();
                Settle();
            }
        }
        finally
        {
            app.VaultPath = saved;
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }

        Expect(failed.Count == 0, "Refused password ok: the field takes the next one as it is typed, on the lock screen and on the Settings gate.",
            "Refused password: " + string.Join("; ", failed));
    }
}
