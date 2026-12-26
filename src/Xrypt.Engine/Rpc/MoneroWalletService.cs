using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Provides the wallet operations the program uses and owns the wallet lifecycle: it brings a wallet online from its
/// secrets, exposes balance, addresses, sending and history, and on lock tears everything down and shreds the
/// temporary files.
/// </summary>
public sealed class MoneroWalletService : IAsyncDisposable
{
    private readonly string _walletRpcBinary;
    private readonly WalletRpcOptions _options;
    private MoneroProcessManager? _proc;
    private MoneroRpcClient? _rpc;
    private string _daemon = string.Empty; // node of the open wallet

    // Each close increments the generation under _lifecycle. An open publishes its backend only when no close happened
    // after its own start, so a lock that closes the service while a backend is starting never leaves that backend,
    // keys included, running once it would have been published.
    private readonly object _lifecycle = new();
    private int _generation;

    public bool IsOpen => _rpc is not null;

    /// <summary>Gets whether this service runs its wallets without any node (<see cref="WalletRpcOptions.Offline"/>).</summary>
    public bool IsOffline => _options.Offline;

    /// <summary>Gets whether the open wallet resumed from files taken at its last close instead of being restored.</summary>
    public bool Resumed { get; private set; }

    /// <summary>Gets whether the files in the session folder of the open wallet hold a scan to go on from: it was opened from
    /// such files, or stored once it had found every coin. Before that they hold none, or a part of one that its backend
    /// alone knows about.</summary>
    public bool HasStoredScan { get; private set; }

    /// <summary>Gets whether the wallet-rpc process exited under an open wallet (a crash or an outside kill). It tells a
    /// vanished backend from a slow node, so the UI can offer a restart instead of repeating connection errors.</summary>
    public bool BackendExited => _proc?.HasProcessExited == true;

    /// <summary>Gets whether the open wallet syncs from the user's own private test chain (a local regtest node).</summary>
    public bool IsLocalTestChain => _proc?.IsLocalTestChain == true;

    /// <summary>Gets the certificate the open wallet's node showed when the backend started, the one the backend runs
    /// pinned to for this session because the node is not pinned yet (see <see cref="MoneroProcessManager.SessionCertificate"/>);
    /// null otherwise.</summary>
    public NodeCertificate? SessionCertificate => _proc?.SessionCertificate;

    /// <param name="walletRpcBinary">The path to monero-wallet-rpc.</param>
    /// <param name="proxyAddress">An optional SOCKS proxy ("host:port") for the backend's node traffic; null or empty
    /// means a direct connection.</param>
    public MoneroWalletService(string walletRpcBinary, string? proxyAddress = null)
        : this(walletRpcBinary, new WalletRpcOptions { ProxyAddress = proxyAddress })
    {
    }

    public MoneroWalletService(string walletRpcBinary, WalletRpcOptions options)
    {
        _walletRpcBinary = walletRpcBinary;
        ArgumentNullException.ThrowIfNull(options);
        _options = options with
        {
            ProxyAddress = string.IsNullOrWhiteSpace(options.ProxyAddress) ? null : options.ProxyAddress.Trim(),
        };
    }

    /// <summary>Gets the options of the throwaway backends that make a seed or check that a seed or keys typed for a new
    /// wallet open. They read an address and stop, so they never read a node's certificate first (see
    /// <see cref="WalletRpcOptions.IsHelper"/>). The check before a secure wallet is not one of them.</summary>
    private WalletRpcOptions HelperOptions => _options with { IsHelper = true };

    /// <summary>The number of blocks a new seed's restore height stays below the tip (see <see cref="RestoreHeights"/>).</summary>
    public const ulong GeneratedSeedRestoreMargin = RestoreHeights.SafetyMargin;

    /// <summary>
    /// Generates a new Monero wallet and returns its 25-word mnemonic and a restore height. A throwaway
    /// monero-wallet-rpc runs in its own session folder, creates a deterministic wallet and returns the seed, and then
    /// everything is shredded. Nothing is written to persistent storage; the caller decides whether the seed goes into
    /// the vault.
    /// <para>
    /// The restore height is the node's tip, read before the seed exists so that no payment to it can lie below it,
    /// capped by the clock estimate and lowered by <see cref="GeneratedSeedRestoreMargin"/>
    /// (<see cref="RestoreHeights.ForNewSeed"/>). It is 0, a full and always safe scan, when the node cannot be
    /// reached. The get_height of wallet-rpc right after create_wallet reports the wallet's local chain (1 for a new
    /// wallet) and not the tip, so it is not used.
    /// </para>
    /// </summary>
    public async Task<(string mnemonic, ulong restoreHeight)> GenerateNewSeedAsync(
        MoneroNetwork network, string daemonAddress, CancellationToken ct = default)
    {
        GeneratedSeed seed = await GenerateNewWalletAsync(network, daemonAddress, ct).ConfigureAwait(false);
        return (seed.Mnemonic, seed.RestoreHeight);
    }

    /// <summary>
    /// Works like <see cref="GenerateNewSeedAsync"/> and also returns the primary address of the new wallet (the seed
    /// without an offset). A seed wallet is stored with its address from the start, because a slot stored without one
    /// would reveal to whoever opens it that the profile has never been used.
    /// </summary>
    public async Task<GeneratedSeed> GenerateNewWalletAsync(
        MoneroNetwork network, string daemonAddress, CancellationToken ct = default)
    {
        ulong tip = 0;
        try
        {
            // Any certificate will do, as for the helper below: the node is not pinned yet, its answer is capped by the clock
            // estimate, and a refusal would leave a new wallet to scan the whole chain.
            tip = _options.Offline ? 0 : await MoneroDiagnostics.ProbeDaemonAsync(daemonAddress, _options.ProxyAddress, NodeTrust.NotChecked, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // An unreachable or unusual node, including one that times out (HttpClient reports a timeout as a
            // cancellation), leaves the tip at 0. The later full scan is slow but cannot lose funds.
        }

        await using var backend = new MoneroProcessManager(_walletRpcBinary, HelperOptions);
        using MoneroRpcClient rpc = await backend.StartServerAsync(network, daemonAddress, ct).ConfigureAwait(false);

        // The seed arrives in a response, and an impostor on the port could supply a seed it already knows.
        backend.EnsureBackendIsOurs();
        string walletPassword = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
        await rpc.CreateWalletAsync("gen", walletPassword, "English", ct).ConfigureAwait(false);

        string mnemonic = (await rpc.QueryKeyAsync("mnemonic", ct).ConfigureAwait(false)).Key;
        string address = (await rpc.GetAddressAsync(0, ct).ConfigureAwait(false)).Address;

        // The owner is checked again after the answers, since a program that took the port after the first check could
        // have answered both calls with a seed it knows.
        backend.EnsureBackendIsOurs();

        try { await rpc.CloseWalletAsync(ct).ConfigureAwait(false); } catch { /* best effort */ }

        if (string.IsNullOrWhiteSpace(mnemonic))
        {
            throw new InvalidOperationException("monero-wallet-rpc returned an empty mnemonic.");
        }

        if (string.IsNullOrWhiteSpace(address))
        {
            throw new InvalidOperationException("monero-wallet-rpc returned no address for the new wallet.");
        }

        return new GeneratedSeed(mnemonic.Trim(), tip == 0 ? 0 : RestoreHeights.ForNewSeed(tip, network, DateTimeOffset.UtcNow), address.Trim());
    }

    /// <summary>
    /// Confirms that the credentials open a valid wallet before they are stored in the vault, so a mistyped seed is
    /// caught at import instead of at the next unlock. It is quick, because opening loads the keys and reading the
    /// address needs no chain sync. Returns the primary address, or throws for invalid credentials.
    /// </summary>
    public Task<string> ValidateWalletOpensAsync(WalletCredentials secrets, CancellationToken ct = default) =>
        ValidateSeedOpensAsync(secrets, ct);

    /// <summary>Works like <see cref="ValidateWalletOpensAsync"/>, for key-restored wallets as well as seeds; for keys it
    /// also checks them against the address (see VerifyKeysAsync).</summary>
    public async Task<string> ValidateSeedOpensAsync(WalletCredentials secrets, CancellationToken ct = default)
    {
        await using var backend = new MoneroProcessManager(_walletRpcBinary, HelperOptions);
        using MoneroRpcClient rpc = await backend.StartFromSeedAsync(secrets, ct).ConfigureAwait(false);
        if (secrets.Kind != WalletKind.Seed)
        {
            await VerifyKeysAsync(backend, rpc, secrets, ct).ConfigureAwait(false);
        }

        backend.EnsureBackendIsOurs();
        GetAddressResult primary = await rpc.GetAddressAsync(0, ct).ConfigureAwait(false);
        try { await rpc.CloseWalletAsync(ct).ConfigureAwait(false); } catch { }
        return primary.Address;
    }

    /// <summary>
    /// Returns the main address a secure wallet opens to, using a throwaway backend before the real open. The wallet
    /// comes from <paramref name="kept"/> when there are kept files (they open only with the password derived from the
    /// passphrase), and otherwise from the seed words and the typed passphrase. Nothing is stored, and the caller keeps
    /// <paramref name="typed"/> and <paramref name="kept"/> for the open that follows.
    /// </summary>
    public async Task<string> ValidateSecureWalletAsync(WalletCredentials secrets, EnteredKeys typed, WalletFiles? kept, CancellationToken ct = default)
    {
        // Not a helper: it opens a wallet of the stored wallet's node, so a node not pinned yet is read first, as for the
        // secure wallet that follows, before anything derived from the seed reaches it.
        await using var backend = new MoneroProcessManager(_walletRpcBinary, _options);
        using MoneroRpcClient rpc = kept is null
            ? await backend.StartFromSeedAsync(secrets, typed, ct).ConfigureAwait(false)
            : await backend.StartFromFilesAsync(secrets, kept, typed, ct).ConfigureAwait(false);
        backend.EnsureBackendIsOurs();
        GetAddressResult primary = await rpc.GetAddressAsync(0, ct).ConfigureAwait(false);
        try { await rpc.CloseWalletAsync(ct).ConfigureAwait(false); } catch { }
        return primary.Address;
    }

    /// <summary>
    /// Checks restored keys against the address. generate_from_keys only parses the keys and never confirms that they
    /// belong to the address (monero-wallet-cli does, the RPC does not), and a mismatched view key would produce a
    /// wallet that never sees a payment. Loading a wallet file does perform the check (wallet2::load_keys compares each
    /// secret key with the public key in the address), so the new wallet is closed and opened again and Monero's own
    /// code accepts or rejects the keys.
    /// </summary>
    private async Task VerifyKeysAsync(MoneroProcessManager backend, MoneroRpcClient rpc, WalletCredentials secrets, CancellationToken ct)
    {
        if (await ReopensAsync(backend, rpc, secrets, ct).ConfigureAwait(false))
        {
            return;
        }

        // A view-only copy checks the view key alone, which tells the user which of the two keys is wrong.
        bool isViewKeyMatch = secrets.Kind == WalletKind.Keys
            && await ViewKeyFitsAsync(secrets, ct).ConfigureAwait(false);
        throw new InvalidOperationException(isViewKeyMatch
            ? "That private spend key does not match this address."
            : "That private view key does not match this address.");
    }

    /// <summary>Closes the wallet and opens it again from its file with its password, after confirming the backend owner
    /// as for every call that follows a seed or keys.</summary>
    private static async Task<bool> ReopensAsync(MoneroProcessManager backend, MoneroRpcClient rpc, WalletCredentials secrets, CancellationToken ct)
    {
        backend.EnsureBackendIsOurs();
        await rpc.CloseWalletAsync(ct).ConfigureAwait(false);
        try
        {
            backend.EnsureBackendIsOurs();
            await rpc.OpenWalletAsync(MoneroProcessManager.WalletFileName, secrets.EphemeralWalletPassword, ct).ConfigureAwait(false);
            return true;
        }
        catch (MoneroRpcClient.MoneroRpcException ex) when (ex.Code != 401)
        {
            // wallet-rpc reports a failed key check as a generic "Failed to open wallet", replacing the wallet2
            // "does not correspond" message. The file was written moments ago in this session folder with this exact
            // password, so the keys are what failed.
            return false;
        }
    }

    private async Task<bool> ViewKeyFitsAsync(WalletCredentials secrets, CancellationToken ct)
    {
        var viewOnly = new WalletCredentials
        {
            Kind = WalletKind.ViewOnly,
            Network = secrets.Network,
            Address = secrets.Address,
            ViewKey = secrets.ViewKey,
            RestoreHeight = secrets.RestoreHeight,
            DaemonAddress = secrets.DaemonAddress,
            EphemeralWalletPassword = secrets.EphemeralWalletPassword,
        };
        await using var backend = new MoneroProcessManager(_walletRpcBinary, HelperOptions);
        using MoneroRpcClient rpc = await backend.StartFromSeedAsync(viewOnly, ct).ConfigureAwait(false);
        return await ReopensAsync(backend, rpc, viewOnly, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Brings a wallet online by restoring it from seed or keys in its own backend and recreating the accounts and
    /// subaddresses it had issued before its last lock (<see cref="WalletCredentials.SubaddressCounts"/>). The next new
    /// subaddress therefore continues the sequence instead of reissuing an address that was already given out.
    /// </summary>
    public Task OpenAsync(WalletCredentials secrets, CancellationToken ct = default) => OpenAsync(secrets, null, ct);

    /// <summary>
    /// Works like <see cref="OpenAsync(WalletCredentials, CancellationToken)"/> but resumes from <paramref name="resume"/>
    /// (the files taken at the last close, see <see cref="TakeFilesAsync"/>) when they open, so the scan continues where
    /// it stopped (<see cref="Resumed"/>). Otherwise the wallet is restored and rescans from its restore height. The
    /// caller keeps ownership of <paramref name="resume"/>.
    /// </summary>
    public Task OpenAsync(WalletCredentials secrets, WalletFiles? resume, CancellationToken ct = default) =>
        OpenCoreAsync(secrets, resume, null, ct);

    /// <summary>
    /// Brings a secure wallet online with the typed values in <paramref name="typed"/>, which the caller disposes
    /// afterwards. It opens the kept files in <paramref name="kept"/> when given, and otherwise restores from the seed
    /// words and the passphrase. Kept files that fail to open are an error and never a reason to restore instead, since
    /// the restored wallet would overwrite them at close and they may belong to a different passphrase.
    /// </summary>
    public Task OpenAsync(WalletCredentials secrets, WalletFiles? kept, EnteredKeys typed, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(typed);
        return OpenCoreAsync(secrets, kept, typed, ct);
    }

    private async Task OpenCoreAsync(WalletCredentials secrets, WalletFiles? resume, EnteredKeys? typed, CancellationToken ct)
    {
        if (_options.Offline)
        {
            // Files of a wallet that ever synced refuse outputs, and TakeFilesAsync returns none, so the kept scan is
            // neither used nor replaced while there is no node.
            resume = null;
        }

        int generation = await CloseForOpenAsync().ConfigureAwait(false);
        var backend = new MoneroProcessManager(_walletRpcBinary, _options);
        MoneroRpcClient? rpc = null;
        bool isResumed = false;
        backend.HoldsScan = secrets.SubaddressCounts.Count > 0;
        try
        {
            if (resume is not null && typed is not null)
            {
                rpc = await backend.StartFromFilesAsync(secrets, resume, typed, ct).ConfigureAwait(false);
                isResumed = true;
            }
            else if (resume is not null)
            {
                try
                {
                    rpc = await backend.StartFromFilesAsync(secrets, resume, ct).ConfigureAwait(false);
                    isResumed = true;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    // Files from a different wallet-rpc version, or files that do not open, lead to a restore instead.
                    Log.InfoOnce("sync-resume", "Kept sync progress did not open, so the wallet was restored: " + ex.GetType().Name);
                    await backend.DisposeAsync().ConfigureAwait(false);
                    backend = new MoneroProcessManager(_walletRpcBinary, _options) { HoldsScan = backend.HoldsScan };
                }
            }

            rpc ??= typed is not null
                ? await backend.StartFromSeedAsync(secrets, typed, ct).ConfigureAwait(false)
                : await backend.StartFromSeedAsync(secrets, ct).ConfigureAwait(false);
            await RestoreAddressesAsync(backend, rpc, secrets.SubaddressCounts, ct).ConfigureAwait(false);
            if (backend.HoldsScan)
            {
                await rpc.AutoRefreshAsync(true, ct).ConfigureAwait(false); // a wallet left without it never syncs, so a failure fails the open
            }
        }
        catch
        {
            rpc?.Dispose();
            await backend.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        // Publishing happens only after a complete start, so a failed open leaves the service closed, and only when no
        // close intervened. The caller disposes the typed keys after this, so the file password is copied for the one
        // reopen that follows the scan (ReadPoolAgainAsync), and nothing else of them.
        PoolRead? poolRead = _options.Offline ? null
            : new PoolRead(typed is null ? secrets.EphemeralWalletPassword : null, typed is null ? null : new CharSecret(typed.FilePassword.Span));
        try
        {
            await PublishOrStopAsync(generation, backend, rpc, _options.Offline ? string.Empty : secrets.DaemonAddress, isResumed).ConfigureAwait(false);
        }
        catch
        {
            poolRead?.Dispose();
            throw;
        }

        lock (_lifecycle)
        {
            if (generation == _generation)
            {
                _poolRead = poolRead;
                return;
            }
        }

        poolRead?.Dispose(); // closed in the meantime
    }

    // Reading the transactions that wait in the node once more.

    /// <summary>What is left of reading the node's waiting transactions again for the open wallet: the password for the
    /// reopen, held until that reopen or the close, and whether the reopen is done and only the refresh is missing.</summary>
    private sealed class PoolRead(string? password, CharSecret? typed) : IDisposable
    {
        public bool IsReopened { get; set; }

        public Task OpenAsync(MoneroRpcClient rpc) => typed is null
            ? rpc.OpenWalletAsync(MoneroProcessManager.WalletFileName, password!)
            : rpc.OpenWalletAsync(MoneroProcessManager.WalletFileName, typed);

        public void Dispose() => typed?.Dispose();
    }

    private PoolRead? _poolRead;

    /// <summary>The node a live switch moved the open wallet to, or null while it uses the one it was started with.</summary>
    private (string Address, NodeTrust Trust)? _switchedTo;

    /// <summary>Held while the wallet is closed and opened again in its backend, so no payment is built or broadcast and
    /// no files are taken in between.</summary>
    private readonly SemaphoreSlim _reopenGate = new(1, 1);

    /// <summary>
    /// Gets whether the transactions that wait in the node still have to be read once more. wallet-rpc looks at each of
    /// them once, during the first step of its scan. A payment of this wallet that waits for a block and spends coins the
    /// scan finds only later is taken for a stranger's then and never looked at again: History misses it or shows its
    /// change as an arrival, and the coins it spends count as unspent, until a block holds it. Whoever trusts that pays
    /// twice.
    /// </summary>
    public bool PoolReadDue => _poolRead is not null;

    /// <summary>Gives up the second read, and the password held for it, for a wallet that needs none.</summary>
    public void SkipPoolRead()
    {
        lock (_lifecycle)
        {
            _poolRead?.Dispose();
            _poolRead = null;
        }
    }

    /// <summary>
    /// Reads the transactions that wait in the node once more, now that the scan has found the coins they can spend. The
    /// wallet is stored, closed and opened again in its own backend, because wallet-rpc forgets which of them it has seen
    /// only then, and a refresh follows. When the refresh fails or runs out of time, the next call repeats only the
    /// refresh, and <see cref="PoolReadDue"/> stays set until one succeeds.
    /// </summary>
    /// <exception cref="WalletReopenException">The wallet did not open again, so its backend holds none.</exception>
    public async Task ReadPoolAgainAsync(CancellationToken ct = default)
    {
        if (_poolRead is not { } read)
        {
            return;
        }

        if (!read.IsReopened)
        {
            await _freezeGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await _reopenGate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    await ReopenForPoolAsync(read, ct).ConfigureAwait(false);
                }
                finally
                {
                    _reopenGate.Release();
                }
            }
            finally
            {
                _freezeGate.Release();
            }
        }

        await TrustedRpc.RefreshAsync(ct).ConfigureAwait(false);
        lock (_lifecycle)
        {
            _poolRead = ReferenceEquals(_poolRead, read) ? null : _poolRead;
        }
    }

    /// <summary>Closes and opens the wallet. Up to the store, <paramref name="ct"/> cancels it, so a lock does not wait for
    /// a stalled node; from the close on it runs to the end, since a lock that follows takes the files of an open wallet.
    /// The timed refresh rests meanwhile: open_wallet returns to the node of the command line, and nothing
    /// may reach that one after a live switch to another.</summary>
    private async Task ReopenForPoolAsync(PoolRead read, CancellationToken ct)
    {
        await TrustedRpc.AutoRefreshAsync(false, ct).ConfigureAwait(false);
        bool isClosed = false;
        try
        {
            await TrustedRpc.StoreAsync(ct).ConfigureAwait(false);
            HasStoredScan = true;
            isClosed = true;
            await TrustedRpc.CloseWalletAsync(CancellationToken.None).ConfigureAwait(false);
            await read.OpenAsync(TrustedRpc).ConfigureAwait(false);
            if (_switchedTo is { } node)
            {
                await TrustedRpc.SetDaemonAsync(node.Address, MoneroDiagnostics.IsOwnLocalNode(node.Address), node.Trust, CancellationToken.None).ConfigureAwait(false);
            }

            read.IsReopened = true;
            read.Dispose();
        }
        catch (Exception ex) when (isClosed)
        {
            throw new WalletReopenException(ex);
        }
        finally
        {
            if (!ct.IsCancellationRequested && (!isClosed || read.IsReopened))
            {
                await ResumeRefreshAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>Runs <paramref name="call"/> while the wallet is not being opened again (<see cref="ReadPoolAgainAsync"/>).</summary>
    internal async Task<T> WhileOpenAsync<T>(Func<Task<T>> call, CancellationToken ct)
    {
        await _reopenGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await call().ConfigureAwait(false);
        }
        finally
        {
            _reopenGate.Release();
        }
    }

    /// <summary>Performs the close that starts every open and returns the generation the open publishes under.</summary>
    internal Task<int> CloseForOpenAsync() => CloseCoreAsync();

    /// <summary>Makes <paramref name="proc"/> and <paramref name="rpc"/> the open wallet's backend when no close happened
    /// since <paramref name="generation"/> began, checked under the lock a close takes. Returns false and changes nothing
    /// otherwise.</summary>
    internal bool TryPublish(int generation, MoneroProcessManager proc, MoneroRpcClient rpc, string daemon = "", bool resumed = false)
    {
        lock (_lifecycle)
        {
            if (generation != _generation)
            {
                return false;
            }

            _rpc = rpc;
            _proc = proc;
            _daemon = daemon;
            Resumed = resumed;
            HasStoredScan = resumed;
            return true;
        }
    }

    /// <summary>Calls <see cref="TryPublish"/>, and when a close (a lock) happened during startup, stops the backend here
    /// because nothing else knows about it. The open then ends as canceled, which the wallet screen treats as a lock
    /// during startup.</summary>
    internal async Task PublishOrStopAsync(int generation, MoneroProcessManager proc, MoneroRpcClient rpc, string daemon = "", bool resumed = false)
    {
        if (TryPublish(generation, proc, rpc, daemon, resumed))
        {
            return;
        }

        rpc.Dispose();
        await proc.DisposeAsync().ConfigureAwait(false);
        throw new OperationCanceledException("The wallet was closed before it finished opening.");
    }

    /// <summary>The most accounts, and the most subaddresses in each, that an open creates again.</summary>
    internal const uint MaxRestoredAccounts = 1000;
    internal const uint MaxRestoredPerAccount = 10_000;

    /// <summary>Returns how many accounts an open creates again from <paramref name="counts"/>.</summary>
    private static uint RestoredAccounts(Dictionary<uint, uint> counts) =>
        Math.Min(counts.Keys.DefaultIfEmpty(0u).Max(), MaxRestoredAccounts - 1) + 1;

    /// <summary>Returns how many addresses of <paramref name="account"/> an open creates again, 0 for an account it does
    /// not.</summary>
    internal static uint RestoredAddresses(Dictionary<uint, uint> counts, uint account) =>
        account < RestoredAccounts(counts) ? Math.Clamp(counts.GetValueOrDefault(account), 1, MaxRestoredPerAccount) : 0;

    /// <summary>Creates accounts and subaddresses until each account has at least its recorded count. It extends the list
    /// the wallet displays and what the scan recognizes: wallet-rpc looks 200 subaddresses (50 accounts) past the last one
    /// it knows, so the scan waits for this (<see cref="MoneroProcessManager.HoldsScan"/>). Each call comes after the seed
    /// was sent, so each one first confirms that the port still belongs to the child.</summary>
    private static async Task RestoreAddressesAsync(MoneroProcessManager backend, MoneroRpcClient rpc, Dictionary<uint, uint> counts, CancellationToken ct)
    {
        if (counts.Count == 0)
        {
            return;
        }

        MoneroRpcClient Rpc()
        {
            backend.EnsureBackendIsOurs();
            return rpc;
        }

        uint accountsNeeded = RestoredAccounts(counts);
        uint accounts = (uint)(await Rpc().GetAccountsAsync(ct).ConfigureAwait(false)).Accounts.Count;
        while (accounts < accountsNeeded)
        {
            await Rpc().CreateAccountAsync(string.Empty, ct).ConfigureAwait(false);
            accounts++;
        }

        foreach ((uint account, uint wanted) in counts.OrderBy(kv => kv.Key))
        {
            if (account >= accountsNeeded)
            {
                continue;
            }

            uint existing = (uint)(await Rpc().GetAddressAsync(account, ct).ConfigureAwait(false)).Addresses.Count;
            uint target = Math.Min(wanted, MaxRestoredPerAccount);
            while (target > existing)
            {
                // Some supported wallet-rpc releases reject more than 64 per call ("Count must be between 1 and 64"),
                // and a wallet that had issued more would otherwise never open again.
                uint batch = Math.Min(target - existing, MaxSubaddressesPerCall);
                await Rpc().CreateSubaddressesAsync(account, batch, ct).ConfigureAwait(false);
                existing += batch;
            }
        }
    }

    /// <summary>The largest number of subaddresses one create_address call requests, a limit every supported
    /// monero-wallet-rpc release accepts.</summary>
    internal const uint MaxSubaddressesPerCall = 64;

    private MoneroRpcClient Rpc => _rpc ?? throw new InvalidOperationException("No wallet is open.");

    /// <summary>Gets the open wallet's client after confirming again that the listener on its port is the child. Every
    /// call that returns secrets or spends goes through it, so an impostor that takes the port after startup is never
    /// given a transaction and never gets to supply keys.</summary>
    internal MoneroRpcClient TrustedRpc
    {
        get
        {
            MoneroRpcClient rpc = Rpc;
            _proc?.EnsureBackendIsOurs();
            return rpc;
        }
    }

    /// <summary>Attaches an existing RPC client for unit tests, without starting monero-wallet-rpc. With
    /// <paramref name="reopenPassword"/> the waiting transactions are still to be read again, and with
    /// <paramref name="isResumed"/> the wallet counts as opened from kept files.</summary>
    internal void AttachRpcForTesting(MoneroRpcClient rpc, CharSecret? reopenPassword = null, bool isResumed = false)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        _rpc = rpc;
        Resumed = HasStoredScan = isResumed;
        _poolRead = reopenPassword is null ? null : new PoolRead(null, reopenPassword);
    }

    public async Task<(decimal balance, decimal unlocked)> GetBalanceAsync(CancellationToken ct = default) =>
        await GetBalanceAsync(0, ct).ConfigureAwait(false);

    public async Task<(decimal balance, decimal unlocked)> GetBalanceAsync(uint account, CancellationToken ct = default)
    {
        GetBalanceResult result = await TrustedRpc.GetBalanceAsync(account, ct).ConfigureAwait(false);
        return (MoneroRpcClient.AtomicToXmr(result.Balance), MoneroRpcClient.AtomicToXmr(result.UnlockedBalance));
    }

    public async Task<string> GetPrimaryAddressAsync(CancellationToken ct = default)
    {
        GetAddressResult result = await TrustedRpc.GetAddressAsync(0, ct).ConfigureAwait(false);
        return result.Address;
    }

    public async Task<string> NewSubaddressAsync(string label, CancellationToken ct = default) =>
        (await NewSubaddressAsync(0, label, ct).ConfigureAwait(false)).address;

    /// <summary>Creates a subaddress in <paramref name="account"/> and returns it with its index, which the caller records
    /// so that the count survives a lock.</summary>
    public async Task<(uint index, string address)> NewSubaddressAsync(uint account, string label, CancellationToken ct = default)
    {
        CreateAddressResult result = await TrustedRpc.CreateSubaddressAsync(account, label ?? string.Empty, ct).ConfigureAwait(false);
        return (result.AddressIndex, result.Address);
    }

    /// <summary>Returns every address the wallet has issued in <paramref name="account"/>, starting with index 0.</summary>
    public async Task<IReadOnlyList<AddressInfo>> GetAddressesAsync(uint account, CancellationToken ct = default) =>
        (await TrustedRpc.GetAddressAsync(account, ct).ConfigureAwait(false)).Addresses.OrderBy(a => a.AddressIndex).ToList();

    /// <summary>Returns the wallet's accounts with their balances; labels come from the profile instead.</summary>
    public async Task<GetAccountsResult> GetAccountsAsync(CancellationToken ct = default) =>
        await TrustedRpc.GetAccountsAsync(ct).ConfigureAwait(false);

    /// <summary>Creates an account and returns its index and main address.</summary>
    public async Task<(uint index, string address)> NewAccountAsync(CancellationToken ct = default)
    {
        CreateAccountResult result = await TrustedRpc.CreateAccountAsync(string.Empty, ct).ConfigureAwait(false);
        return (result.AccountIndex, result.Address);
    }

    /// <summary>Signs <paramref name="message"/> with the spend key for the main address.</summary>
    public async Task<string> SignMessageAsync(string message, CancellationToken ct = default) =>
        (await TrustedRpc.SignAsync(message ?? string.Empty, 0, 0, "spend", ct).ConfigureAwait(false)).Signature;

    /// <summary>Signs <paramref name="message"/> with the view key, for verification tests.</summary>
    internal async Task<string> SignMessageWithViewKeyAsync(string message, CancellationToken ct = default) =>
        (await TrustedRpc.SignAsync(message ?? string.Empty, 0, 0, "view", ct).ConfigureAwait(false)).Signature;

    /// <summary>Returns true when <paramref name="signature"/> is a valid spend-key signature of <paramref name="message"/>
    /// for <paramref name="address"/>. A view-key signature is rejected, because holding a view key does not prove
    /// ownership of the funds.</summary>
    public async Task<bool> VerifyMessageAsync(string message, string address, string signature, CancellationToken ct = default)
    {
        (bool isValid, string type) = await VerifyMessageWithTypeAsync(message, address, signature, ct).ConfigureAwait(false);
        return isValid && type == "spend";
    }

    /// <summary>Verifies <paramref name="signature"/> and returns its validity together with the key type
    /// (<c>"spend"</c> or <c>"view"</c>).</summary>
    public async Task<(bool good, string signatureType)> VerifyMessageWithTypeAsync(
        string message, string address, string signature, CancellationToken ct = default)
    {
        VerifyResult result = await TrustedRpc.VerifyAsync(message ?? string.Empty, address.Trim(), signature.Trim(), ct).ConfigureAwait(false);
        string type = (result.SignatureType ?? string.Empty).Trim().ToLowerInvariant();
        return (result.Good, result.Good ? type : string.Empty);
    }

    /// <summary>Creates a reserve proof that <paramref name="account"/> holds at least <paramref name="amount"/> XMR or,
    /// when the amount is null, every unspent coin of that account except frozen ones (locked coins included, as
    /// wallet-rpc selects them), without revealing other accounts.</summary>
    public async Task<string> GetReserveProofAsync(decimal? amount, uint account, string message, CancellationToken ct = default)
    {
        string text = message ?? string.Empty;
        ulong target;
        if (amount is { } a)
        {
            target = MoneroRpcClient.XmrToAtomic(a);
        }
        else
        {
            IncomingTransfersResult unspent = await TrustedRpc.GetUnspentOutputsAsync(account, ct).ConfigureAwait(false);
            target = SumProvableAccountAtomic(unspent.Transfers);
            if (target == 0)
            {
                throw new InvalidOperationException("This account has nothing to prove, because frozen coins are not counted.");
            }
        }

        return (await TrustedRpc.GetReserveProofAsync(target, account, text, ct).ConfigureAwait(false)).Signature;
    }

    /// <summary>Creates a reserve proof covering every account of the wallet (<c>all = true</c>).</summary>
    public async Task<string> GetAllAccountsReserveProofAsync(string message, CancellationToken ct = default) =>
        (await TrustedRpc.GetReserveProofAsync(null, 0, message ?? string.Empty, ct).ConfigureAwait(false)).Signature;

    /// <summary>Returns the total that the wallet-rpc <c>get_reserve_proof</c> can include from one account: every output
    /// that is neither spent nor frozen, locked or not. Requesting exactly this total makes the proof include all of them,
    /// so it covers the whole account and nothing else.</summary>
    internal static ulong SumProvableAccountAtomic(IEnumerable<OwnedOutput> outputs)
    {
        ulong sum = 0;
        foreach (OwnedOutput output in outputs)
        {
            if (!output.Spent && !output.Frozen)
            {
                checked { sum += output.Amount; }
            }
        }

        return sum;
    }

    /// <summary>Checks a reserve proof and returns whether it is valid, the total proven and how much of it is spent.</summary>
    public async Task<(bool good, decimal total, decimal spent)> CheckReserveProofAsync(string address, string message, string signature, CancellationToken ct = default)
    {
        CheckReserveProofResult result = await TrustedRpc.CheckReserveProofAsync(address.Trim(), message ?? string.Empty, signature.Trim(), ct).ConfigureAwait(false);
        return (result.Good, MoneroRpcClient.AtomicToXmr(result.Total), MoneroRpcClient.AtomicToXmr(result.Spent));
    }

    /// <summary>Gets whether the open wallet's node is on this computer, the only kind of node
    /// <see cref="RescanSpentAsync"/> may use.</summary>
    public bool NodeIsLocal => DaemonAddress.IsLoopback(_daemon);

    /// <summary>Gets whether the open wallet's node is monerod on this computer, run by the user's own account, checked now.
    /// Not just any listener of that account: the program on the port has to be monerod (SPEC-1.0.9 D7). Only such a node
    /// may be asked about all key images at once.</summary>
    internal bool NodeIsOwnMonerod => NodeIsLocal && MoneroDiagnostics.OwnLocalNodeProgram(_daemon) is not null;

    /// <summary>
    /// Checks again which outputs are spent. This sends every key image of the wallet to the node
    /// (wallet2::rescan_spent calls /is_key_image_spent), which would let the node recognize each later spend, so it is
    /// refused unless the node is on this computer and run by the user's own account. Ownership is checked at call time
    /// because another account could be listening on the port; monero-wallet-cli likewise refuses it without a trusted
    /// node.
    /// </summary>
    /// <exception cref="InvalidOperationException">Thrown when the node is not local or not run by the user's own account.</exception>
    public Task RescanSpentAsync(CancellationToken ct = default)
    {
        if (!NodeIsOwnMonerod)
        {
            throw new InvalidOperationException(
                "Re-checking spent outputs sends every key image of this wallet to the node, so it runs only with monerod on this computer, run by your own account.");
        }

        return TrustedRpc.RescanSpentAsync(ct);
    }

    /// <summary>Moves the open wallet to another node and keeps the scan progress. A local node run by the user's own
    /// account stays trusted and every other node is untrusted, including a local port held by another account. The
    /// launch applies the same rule: monero-wallet-rpc would trust any loopback node, so its config file says
    /// untrusted-daemon=1 unless the node is the user's own (<see cref="MoneroProcessManager.DaemonConnectionArguments"/>).</summary>
    public Task SetDaemonAsync(string daemonAddress, CancellationToken ct = default) =>
        SwitchDaemonAsync(daemonAddress, NodeTrust.For(daemonAddress, storedPin: null, skipped: false), ct);

    /// <summary>Switches live to a node whose certificate is not checked. The opt-out is read from
    /// <paramref name="secrets"/>, the open wallet's own record (<see cref="WalletCredentials.IsUnchecked"/>: its node
    /// or a backup, marked by the user), never inferred from the address, so no caller can send
    /// <c>ssl_allow_any_cert</c> for a node the user did not choose to leave unchecked. Use the wallet launch path for
    /// a node whose certificate is read first.</summary>
    /// <exception cref="InvalidOperationException">The wallet holds no opt-out for this node.</exception>
    public Task SetDaemonWithoutCertificateCheckAsync(WalletCredentials secrets, string daemonAddress, CancellationToken ct = default)
    {
        RequireCertificateOptOut(secrets, daemonAddress);
        return SwitchDaemonAsync(daemonAddress, NodeTrust.NotChecked, ct);
    }

    /// <summary>Throws when <paramref name="daemonAddress"/> is an <c>https://</c> node on another computer (one whose
    /// certificate a launch reads first, <see cref="NodeTrust.ReadsFirst"/>) and <paramref name="secrets"/> does not record
    /// the user's choice to use it without checking its certificate: the rule
    /// <see cref="SetDaemonWithoutCertificateCheckAsync"/> applies. The documented exceptions (an <c>http://</c> node, a
    /// node on this computer, an <c>.onion</c> or <c>.i2p</c> node) are never checked and need no choice.</summary>
    /// <exception cref="InvalidOperationException">The wallet holds no opt-out for this clearnet https node.</exception>
    public static void RequireCertificateOptOut(WalletCredentials secrets, string daemonAddress)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        if (NodeTrust.ReadsFirst(daemonAddress) && !secrets.IsUnchecked(daemonAddress))
        {
            throw new InvalidOperationException("This node's certificate is checked. Pin it, or choose to use it without a check, first.");
        }
    }

    /// <summary>Switches live to an https:// node pinned to <paramref name="pin"/> (<see cref="NodePin"/>): wallet-rpc
    /// then refuses any other certificate, as after a pinned launch.</summary>
    public Task SetDaemonPinnedAsync(string daemonAddress, string pin, CancellationToken ct = default) =>
        SwitchDaemonAsync(daemonAddress, NodeTrust.Pinned(pin), ct);

    private async Task SwitchDaemonAsync(string daemonAddress, NodeTrust trust, CancellationToken ct)
    {
        if (_options.Offline)
        {
            throw new InvalidOperationException("This wallet is open without a connection, so it uses no node. Choose a connection in Settings, then lock and unlock.");
        }

        if (!DaemonAddress.IsValid(daemonAddress))
        {
            throw new ArgumentException("Daemon address must be a valid http(s) URL.", nameof(daemonAddress));
        }

        string address = daemonAddress.Trim();
        await WhileOpenAsync(async () =>
        {
            await TrustedRpc.SetDaemonAsync(address, MoneroDiagnostics.IsOwnLocalNode(address), trust, ct).ConfigureAwait(false);
            _daemon = address;
            _switchedTo = (address, trust);
            return true;
        }, ct).ConfigureAwait(false);
    }

    /// <summary>Returns the private keys and seed of the open wallet for a backup the user asked to view. The seed is
    /// empty for a key-restored wallet without one, and the spend key is empty for a view-only wallet.</summary>
    public async Task<(string mnemonic, string viewKey, string spendKey)> GetKeysAsync(CancellationToken ct = default)
    {
        string mnemonic = await QueryKeyOrEmptyAsync("mnemonic", ct).ConfigureAwait(false);
        (string viewKey, string spendKey) = await GetPrivateKeysAsync(ct).ConfigureAwait(false);
        return (mnemonic, viewKey, spendKey);
    }

    /// <summary>Returns only the private view and spend keys, for a screen that does not need the seed. The query_key
    /// call of wallet-rpc has no public keys, which are read from the address instead (see <see cref="MoneroAddressKeys"/>).</summary>
    public async Task<(string viewKey, string spendKey)> GetPrivateKeysAsync(CancellationToken ct = default) =>
        (await QueryKeyOrEmptyAsync("view_key", ct).ConfigureAwait(false), await QueryKeyOrEmptyAsync("spend_key", ct).ConfigureAwait(false));

    private async Task<string> QueryKeyOrEmptyAsync(string type, CancellationToken ct)
    {
        try
        {
            return (await TrustedRpc.QueryKeyAsync(type, ct).ConfigureAwait(false)).Key;
        }
        catch (MoneroRpcClient.MoneroRpcException)
        {
            return string.Empty; // this kind of wallet does not have that key
        }
    }

    /// <summary>
    /// Builds the transaction without broadcasting it and returns the exact fee, which is fixed in the signed
    /// transaction, with the metadata <see cref="RelaySendAsync"/> needs to broadcast it later. Nothing reaches the
    /// network before the relay, and discarding the result cancels the send completely.
    /// </summary>
    public Task<TransferResult> PrepareSendAsync(string address, decimal xmr, uint priority, CancellationToken ct = default) =>
        PrepareSendAsync([(address, xmr)], 0, priority, ct);

    /// <summary>Builds a single transaction that pays every destination from <paramref name="account"/>, without
    /// broadcasting it (see the single-destination overload).</summary>
    public async Task<TransferResult> PrepareSendAsync(IReadOnlyList<(string address, decimal xmr)> destinations, uint account, uint priority, CancellationToken ct = default)
    {
        TransferResult result = await BuildTransferAsync(destinations, account, priority, ct).ConfigureAwait(false);
        // A reply without these ({} parses to empty strings) would otherwise be kept as a payment with no txid or proof.
        if (string.IsNullOrWhiteSpace(result.TxMetadata) || string.IsNullOrWhiteSpace(result.TxHash) || string.IsNullOrWhiteSpace(result.TxKey))
        {
            throw new InvalidOperationException("The wallet backend returned an incomplete prepared send.");
        }

        return result;
    }

    /// <summary>Works like <see cref="PrepareSendAsync(IReadOnlyList{ValueTuple{string, decimal}}, uint, uint, CancellationToken)"/>
    /// in a watch-only wallet, whose answer is an unsigned set for the wallet that holds the spend key. The txid and key it
    /// names change when the set is signed, so neither is used.</summary>
    internal async Task<TransferResult> PrepareUnsignedAsync(IReadOnlyList<(string address, decimal xmr)> destinations, uint account, uint priority, CancellationToken ct = default)
    {
        TransferResult result = await BuildTransferAsync(destinations, account, priority, ct).ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(result.UnsignedTxSet)
            ? throw new InvalidOperationException("The wallet backend returned no payment to sign.")
            : result;
    }

    private async Task<TransferResult> BuildTransferAsync(IReadOnlyList<(string address, decimal xmr)> destinations, uint account, uint priority, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(destinations);
        if (destinations.Count is 0 or > MaxDestinations)
        {
            throw new ArgumentException($"A transaction can pay from 1 to {MaxDestinations} recipients.", nameof(destinations));
        }

        var atomic = new List<(string address, ulong atomic)>(destinations.Count);
        uint level = priority;
        foreach ((string address, decimal xmr) in destinations)
        {
            (string destination, ulong amount, level) = ValidateSendArgs(address, xmr, priority);
            atomic.Add((destination, amount));
        }

        return await WhileOpenAsync(() => TrustedRpc.PrepareTransferAsync(atomic, account, level, ct), ct).ConfigureAwait(false);
    }

    /// <summary>The recipient limit. A Monero transaction has at most 16 outputs, and one of them is change.</summary>
    public const int MaxDestinations = 15;

    /// <summary>Broadcasts a transaction built earlier by <see cref="PrepareSendAsync"/> and returns its hash.</summary>
    public async Task<string> RelaySendAsync(string txMetadata, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(txMetadata))
        {
            throw new ArgumentException("The transaction metadata is empty.", nameof(txMetadata));
        }

        RelayTxResult result = await WhileOpenAsync(() => TrustedRpc.RelayTxAsync(txMetadata.Trim(), ct), ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(result.TxHash))
        {
            // Not a success: the reply does not say the transaction was broadcast, so the caller says to check History.
            throw new InvalidOperationException("The wallet backend did not confirm the broadcast.");
        }

        return result.TxHash;
    }

    /// <summary>
    /// Builds the transactions that sweep the whole spendable balance to <paramref name="address"/> without
    /// broadcasting them (do_not_relay). As with <see cref="PrepareSendAsync"/>, the exact fees are fixed in the signed
    /// transactions, discarding the result cancels everything, and each metadata entry is broadcast through
    /// <see cref="RelaySendAsync"/>. A wallet with many outputs may need several transactions for one sweep.
    /// </summary>
    public Task<SweepAllResult> PrepareSweepAllAsync(string address, uint priority, CancellationToken ct = default) =>
        PrepareSweepAllAsync(address, 0, priority, ct);

    public async Task<SweepAllResult> PrepareSweepAllAsync(string address, uint account, uint priority, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            throw new ArgumentException("The destination address is empty.", nameof(address));
        }

        if (priority > 3)
        {
            priority = 3;
        }

        SweepAllResult result = await WhileOpenAsync(() => TrustedRpc.PrepareSweepAllAsync(address.Trim(), account, priority, ct), ct).ConfigureAwait(false);
        if (result.TxMetadataList.Count == 0
            || result.TxMetadataList.Count != result.AmountList.Count
            || result.TxMetadataList.Count != result.FeeList.Count
            || result.TxMetadataList.Count != result.TxHashList.Count
            || result.TxMetadataList.Count != result.TxKeyList.Count
            || result.TxMetadataList.Any(string.IsNullOrWhiteSpace)
            || result.TxHashList.Any(string.IsNullOrWhiteSpace)
            || result.TxKeyList.Any(string.IsNullOrWhiteSpace))
        {
            throw new InvalidOperationException("The wallet backend returned an incomplete prepared sweep.");
        }

        return result;
    }

    private static (string address, ulong atomic, uint priority) ValidateSendArgs(string address, decimal xmr, uint priority)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            throw new ArgumentException("The destination address is empty.", nameof(address));
        }

        if (xmr <= 0m)
        {
            throw new ArgumentException("The amount must be greater than zero.", nameof(xmr));
        }

        if (priority > 3)
        {
            priority = 3;
        }

        ulong atomic = MoneroRpcClient.XmrToAtomic(xmr);
        if (atomic == 0)
        {
            throw new ArgumentException("The amount is smaller than one atomic unit.", nameof(xmr));
        }

        return (address.Trim(), atomic, priority);
    }

    public async Task<ulong> GetHeightAsync(CancellationToken ct = default) =>
        (await TrustedRpc.GetHeightAsync(ct).ConfigureAwait(false)).Height;

    /// <summary>Runs a synchronous refresh. It can be slow, and callers treat a timeout as harmless.</summary>
    public async Task RefreshAsync(CancellationToken ct = default) =>
        await TrustedRpc.RefreshAsync(ct).ConfigureAwait(false);

    /// <summary>Returns the transaction private key of an outgoing transaction, which proves a payment on an explorer.</summary>
    /// <exception cref="InvalidOperationException">Thrown when the backend answers without a key.</exception>
    public async Task<string> GetTxKeyAsync(string txid, CancellationToken ct = default)
    {
        string key = (await TrustedRpc.GetTxKeyAsync(txid.Trim(), ct).ConfigureAwait(false)).TxKey;
        return string.IsNullOrWhiteSpace(key)
            ? throw new InvalidOperationException("The wallet backend returned no key for that transaction.")
            : key;
    }

    /// <summary>Verifies a payment from its txid, transaction key and address, and returns the atomic amount received,
    /// the confirmation count and whether it is still in the pool.</summary>
    public async Task<(ulong received, ulong confirmations, bool inPool)> CheckTxKeyAsync(
        string txid, string txKey, string address, CancellationToken ct = default)
    {
        CheckTxKeyResult result = await TrustedRpc.CheckTxKeyAsync(txid.Trim(), txKey.Trim(), address.Trim(), ct).ConfigureAwait(false);
        return (result.Received, result.Confirmations, result.InPool);
    }

    public Task<IReadOnlyList<TransferEntry>> GetHistoryAsync(CancellationToken ct = default) => GetHistoryAsync(0, ct);

    /// <summary>Returns the history of one account, newest first.</summary>
    public async Task<IReadOnlyList<TransferEntry>> GetHistoryAsync(uint account, CancellationToken ct = default)
    {
        GetTransfersResult result = await TrustedRpc.GetTransfersAsync(account, ct).ConfigureAwait(false);
        return MergeTransfers(result);
    }

    /// <summary>Returns the history of every account, newest first.</summary>
    public async Task<IReadOnlyList<TransferEntry>> GetWholeHistoryAsync(CancellationToken ct = default) =>
        MergeTransfers(await TrustedRpc.GetAllTransfersAsync(ct).ConfigureAwait(false));

    /// <summary>Combines every kind of transfer into one list, newest first. A failed send appears once, as failed, even
    /// when wallet-rpc also lists it as pending or sent.</summary>
    internal static List<TransferEntry> MergeTransfers(GetTransfersResult r)
    {
        var failed = new HashSet<string>(r.Failed.Select(t => t.TxId), StringComparer.Ordinal);
        var all = new List<TransferEntry>();
        all.AddRange(r.In);
        all.AddRange(r.Out.Where(t => !failed.Contains(t.TxId)));
        all.AddRange(r.Pending.Where(t => !failed.Contains(t.TxId)));
        all.AddRange(r.Pool);
        all.AddRange(r.Failed);
        return all.OrderByDescending(t => t.Timestamp).ToList();
    }

    // Coin control.

    /// <summary>Tracks the key images confirmed frozen in this backend since it opened, together with freeze calls still in
    /// progress, so concurrent coin-control refreshes neither treat an unconfirmed freeze as done nor thaw a freeze that is
    /// under way.</summary>
    private readonly object _freezeSync = new();
    private readonly SemaphoreSlim _freezeGate = new(1, 1);
    private readonly HashSet<string> _frozenConfirmed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _freezingInFlight = new(StringComparer.Ordinal);

    private bool IsConfirmedFrozenHere(string keyImage)
    {
        lock (_freezeSync)
        {
            return _frozenConfirmed.Contains(keyImage);
        }
    }

    private bool IsFrozenOrFreezingHere(string keyImage)
    {
        lock (_freezeSync)
        {
            return _frozenConfirmed.Contains(keyImage) || _freezingInFlight.ContainsKey(keyImage);
        }
    }

    private void BeginFreezing(string keyImage)
    {
        lock (_freezeSync)
        {
            _freezingInFlight[keyImage] = _freezingInFlight.GetValueOrDefault(keyImage) + 1;
        }
    }

    private void EndFreezing(string keyImage, bool succeeded)
    {
        lock (_freezeSync)
        {
            if (_freezingInFlight.TryGetValue(keyImage, out int count))
            {
                if (count <= 1)
                {
                    _freezingInFlight.Remove(keyImage);
                }
                else
                {
                    _freezingInFlight[keyImage] = count - 1;
                }
            }

            if (succeeded)
            {
                _frozenConfirmed.Add(keyImage);
            }
        }
    }

    private void ClearConfirmedFrozen(string keyImage)
    {
        lock (_freezeSync)
        {
            _frozenConfirmed.Remove(keyImage);
        }
    }

    /// <summary>Returns the account's unspent outputs, largest first.</summary>
    public async Task<IReadOnlyList<OwnedOutput>> GetCoinsAsync(uint account, CancellationToken ct = default)
    {
        IncomingTransfersResult result = await TrustedRpc.GetUnspentOutputsAsync(account, ct).ConfigureAwait(false);
        return result.Transfers.Where(o => !o.Spent).OrderByDescending(o => o.Amount).ThenBy(o => o.BlockHeight).ToList();
    }

    /// <summary>Reads what a new restore height depends on, over every account of the wallet: the coin list on screen
    /// covers one account only. The coins of each account that are not frozen have to add up to its balance, which
    /// wallet-rpc computes apart from the list, so a list that is cut short or changed between two calls does not pass as
    /// complete.</summary>
    public async Task<WalletScan> ReadScanAsync(CancellationToken ct = default)
    {
        ulong height = await GetHeightAsync(ct).ConfigureAwait(false);
        GetTransfersResult history = await TrustedRpc.GetAllTransfersAsync(ct).ConfigureAwait(false);
        GetAccountsResult accounts = await GetAccountsAsync(ct).ConfigureAwait(false);
        var unspent = new List<ulong>();
        var addresses = new Dictionary<uint, uint>();
        bool consistent = accounts.Accounts.Count is > 0 and <= (int)MaxRestoredAccounts;
        foreach (AccountInfo account in accounts.Accounts.Take((int)MaxRestoredAccounts))
        {
            IReadOnlyList<OwnedOutput> coins = await GetCoinsAsync(account.AccountIndex, ct).ConfigureAwait(false);
            unspent.AddRange(coins.Select(c => c.BlockHeight));
            UInt128 spendable = 0;
            foreach (OwnedOutput coin in coins.Where(c => !c.Frozen))
            {
                spendable += coin.Amount;
            }

            uint issued = (uint)(await GetAddressesAsync(account.AccountIndex, ct).ConfigureAwait(false)).Count;
            addresses[account.AccountIndex] = issued;
            consistent &= spendable == account.Balance && issued <= MaxRestoredPerAccount;
        }

        var confirmed = history.In.Concat(history.Out).Select(t => t.Height).Where(h => h > 0).ToList();
        return new WalletScan(
            height,
            unspent,
            confirmed,
            history.Out.Select(t => t.Height).DefaultIfEmpty(0UL).Max(),
            history.Pending.Count > 0 || history.Out.Any(t => t.Height == 0),
            addresses,
            consistent);
    }

    /// <summary>Freezes or thaws one coin in the running backend.</summary>
    /// <exception cref="ArgumentException">Thrown when <paramref name="keyImage"/> is not a key image.</exception>
    public async Task SetFrozenAsync(string keyImage, bool frozen, CancellationToken ct = default)
    {
        if (!Vault.SlotContent.IsKeyImage(keyImage))
        {
            throw new ArgumentException("That value is not the key image of a coin.", nameof(keyImage));
        }

        await _freezeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (frozen)
            {
                await FreezeCoreAsync(keyImage, ct).ConfigureAwait(false);
            }
            else
            {
                await TrustedRpc.ThawAsync(keyImage, ct).ConfigureAwait(false);
                ClearConfirmedFrozen(keyImage);
            }
        }
        finally
        {
            _freezeGate.Release();
        }
    }

    private async Task FreezeCoreAsync(string keyImage, CancellationToken ct)
    {
        BeginFreezing(keyImage);
        bool hasSucceeded = false;
        try
        {
            await TrustedRpc.FreezeAsync(keyImage, ct).ConfigureAwait(false);
            hasSucceeded = true;
        }
        finally
        {
            EndFreezing(keyImage, hasSucceeded);
        }
    }

    /// <summary>
    /// Freezes every coin in <paramref name="keyImages"/> that this backend has found since it opened. A coin the scan
    /// has not reached is unknown to wallet-rpc, so its freeze fails and a later call freezes it once found, although it
    /// is an ordinary coin from the moment the scan finds it. Callers run this on every refresh and just before building
    /// a transaction, and do not build one while the scan continues if the returned count is below the list size.
    /// Returns how many coins of the list are now confirmed frozen here.
    /// </summary>
    public async Task<int> ApplyFrozenAsync(IReadOnlyCollection<string> keyImages, CancellationToken ct = default)
    {
        string[] listed = keyImages.ToArray(); // a snapshot, since the caller's list may change meanwhile
        await _freezeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            foreach (string keyImage in listed)
            {
                if (!Vault.SlotContent.IsKeyImage(keyImage) || IsConfirmedFrozenHere(keyImage))
                {
                    continue;
                }

                try
                {
                    await FreezeCoreAsync(keyImage, ct).ConfigureAwait(false);
                }
                catch (MoneroRpcClient.MoneroRpcException)
                {
                    // the scan has not found it yet, so the next call tries again
                }
            }

            return listed.Count(IsConfirmedFrozenHere);
        }
        finally
        {
            _freezeGate.Release();
        }
    }

    /// <summary>
    /// Does the reverse of <see cref="ApplyFrozenAsync"/>: it thaws each coin in <paramref name="coins"/> that the backend
    /// holds frozen although <paramref name="keyImages"/> (the vault list) does not name it and this backend did not
    /// freeze it. Such a freeze comes from files kept at an earlier lock when the coin was unfrozen afterwards with no
    /// lock since, or from a payment built from chosen coins whose thaw failed or whose files a lock took before the thaw
    /// (<see cref="BuildFromCoinsAsync{T}"/>). The vault list is authoritative. Each thawed coin has
    /// <see cref="OwnedOutput.Frozen"/> cleared, and a coin the backend refuses to thaw is retried next time. Returns the
    /// number thawed.
    /// </summary>
    public async Task<int> ThawUnlistedAsync(IReadOnlyList<OwnedOutput> coins, IReadOnlyCollection<string> keyImages, CancellationToken ct = default)
    {
        var listed = new HashSet<string>(keyImages, StringComparer.Ordinal);
        await _freezeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            int thawed = 0;
            foreach (OwnedOutput coin in coins.ToArray())
            {
                if (!coin.Frozen || listed.Contains(coin.KeyImage) || !Vault.SlotContent.IsKeyImage(coin.KeyImage) || IsFrozenOrFreezingHere(coin.KeyImage))
                {
                    continue;
                }

                try
                {
                    await TrustedRpc.ThawAsync(coin.KeyImage, ct).ConfigureAwait(false);
                    coin.Frozen = false;
                    thawed++;
                }
                catch (MoneroRpcClient.MoneroRpcException)
                {
                    // retried on the next call
                }
            }

            return thawed;
        }
        finally
        {
            _freezeGate.Release();
        }
    }

    /// <summary>
    /// Runs <paramref name="work"/> (freezing the coins, then building the payment) with the wallet-rpc timed refresh
    /// turned off, so the scan cannot find a coin between the two steps. Afterwards the refresh is turned back on, with a
    /// few attempts, because a wallet left without it stops syncing. If the backend cannot turn it off, the work runs
    /// anyway, and <paramref name="work"/> still refuses a payment while the scan is behind.
    /// </summary>
    public async Task<T> WithRefreshPausedAsync<T>(Func<Task<T>> work, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        bool isPaused = false;
        try
        {
            await TrustedRpc.AutoRefreshAsync(false, ct).ConfigureAwait(false);
            isPaused = true;
        }
        catch (MoneroRpcClient.MoneroRpcException)
        {
            // this wallet-rpc lacks the call; the scan check inside the work still applies
        }

        try
        {
            return await work().ConfigureAwait(false);
        }
        finally
        {
            if (isPaused)
            {
                await ResumeRefreshAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task ResumeRefreshAsync()
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await TrustedRpc.AutoRefreshAsync(true, deadline.Token).ConfigureAwait(false);
                return;
            }
            catch (Exception ex) when (ex is MoneroRpcClient.MoneroRpcException or OperationCanceledException or TimeoutException or HttpRequestException or InvalidOperationException)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false);
            }
        }

        Log.WarnOnce("auto-refresh-resume", "The wallet refresh was not turned back on. Refresh on the wallet screen syncs it.");
    }

    // Choosing the coins a payment spends.

    /// <summary>Returns the key images <paramref name="prepared"/> spends as wallet-rpc reported them, lowercased and
    /// without duplicates, or an empty list when it reported none. Supported wallet-rpc releases report them for
    /// do_not_relay transactions as well.</summary>
    public static IReadOnlyList<string> SpentBy(TransferResult prepared) =>
        CleanKeyImages(prepared?.SpentKeyImages?.KeyImages);

    /// <summary>Returns the key images spent by every transaction of <paramref name="sweep"/>, or an empty list unless
    /// wallet-rpc reported them for each transaction.</summary>
    public static IReadOnlyList<string> SpentBy(SweepAllResult sweep)
    {
        if (sweep?.SpentKeyImagesList is not { } perTransaction || perTransaction.Count != sweep.TxMetadataList.Count
            || perTransaction.Exists(l => l?.KeyImages is not { Count: > 0 }))
        {
            return [];
        }

        return CleanKeyImages(perTransaction.SelectMany(l => l!.KeyImages!));
    }

    // Values are not filtered, so a malformed key image stays as it is and the check against the chosen coins fails on it.
    private static List<string> CleanKeyImages(IEnumerable<string?>? keyImages) =>
        (keyImages ?? []).Select(k => (k ?? string.Empty).Trim().ToLowerInvariant()).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>Returns the coins in <paramref name="coins"/> that <paramref name="keyImages"/> names, in that order. A key
    /// image without a matching coin is skipped, and the caller compares the counts.</summary>
    public static IReadOnlyList<OwnedOutput> CoinsOf(IEnumerable<string> keyImages, IEnumerable<OwnedOutput> coins)
    {
        ArgumentNullException.ThrowIfNull(keyImages);
        ArgumentNullException.ThrowIfNull(coins);
        var byImage = new Dictionary<string, OwnedOutput>(StringComparer.Ordinal);
        foreach (OwnedOutput coin in coins)
        {
            if (coin.KeyImage.Length > 0)
            {
                byImage.TryAdd(coin.KeyImage.ToLowerInvariant(), coin);
            }
        }

        return keyImages.Select(k => byImage.GetValueOrDefault(k.ToLowerInvariant())).OfType<OwnedOutput>().ToList();
    }

    /// <summary>Returns the account's unspent coins that <paramref name="keyImages"/> names, in that order. These are the
    /// coins a prepared payment spends; it has not been broadcast, so they are still unspent.</summary>
    public async Task<IReadOnlyList<OwnedOutput>> CoinsSpentAsync(uint account, IReadOnlyList<string> keyImages, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(keyImages);
        IncomingTransfersResult result = await TrustedRpc.GetUnspentOutputsAsync(account, ct).ConfigureAwait(false);
        return CoinsOf(keyImages, result.Transfers.Where(o => !o.Spent));
    }

    /// <summary>
    /// Builds a payment that spends only <paramref name="chosen"/>, the key images of coins in <paramref name="account"/>.
    /// Every other unfrozen coin of the account is frozen in this backend for the build and thawed right after, all under
    /// the coin-control gate, so no freeze, thaw or frozen-list reconcile runs in between and no other build can start.
    /// The vault frozen list (<paramref name="keepFrozen"/>) is never thawed or changed here. Wallet-rpc then has nothing
    /// else to choose from, and the result is still checked against the choice: a payment that spends any other coin, or
    /// whose coins wallet-rpc does not report (<paramref name="spentOf"/>), is discarded (it was built with do_not_relay,
    /// so nothing left the computer) and this method throws.
    /// <para>A failed thaw leaves a coin frozen in the backend only. The vault does not list it, so
    /// <see cref="ThawUnlistedAsync"/> thaws it on the next refresh. A crashed backend loses its freezes along with its
    /// shredded session folder, and files kept by a lock with such a freeze are thawed the same way when they open.</para>
    /// <para>Callers run this with the backend's timed refresh off (<see cref="WithRefreshPausedAsync{T}"/>), so the scan
    /// cannot find a coin between the freezes and the build.</para>
    /// </summary>
    /// <exception cref="ArgumentException">Thrown when no coin is chosen or a chosen value is not a key image.</exception>
    /// <exception cref="InvalidOperationException">Thrown when a chosen coin cannot be spent now, the other coins could not
    /// be excluded, or the built payment does not match the choice.</exception>
    public async Task<T> BuildFromCoinsAsync<T>(uint account, IReadOnlyCollection<string> chosen, IReadOnlyCollection<string> keepFrozen,
        Func<Task<T>> build, Func<T, IReadOnlyList<string>> spentOf, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(chosen);
        ArgumentNullException.ThrowIfNull(build);
        ArgumentNullException.ThrowIfNull(spentOf);
        var wanted = new HashSet<string>(chosen, StringComparer.Ordinal);
        if (wanted.Count == 0 || !wanted.All(Vault.SlotContent.IsKeyImage))
        {
            throw new ArgumentException("Choose at least one coin.", nameof(chosen));
        }

        var listed = new HashSet<string>(keepFrozen ?? [], StringComparer.Ordinal);
        await _freezeGate.WaitAsync(ct).ConfigureAwait(false);
        var heldBack = new List<string>();
        try
        {
            IncomingTransfersResult unspent = await TrustedRpc.GetUnspentOutputsAsync(account, ct).ConfigureAwait(false);
            List<OwnedOutput> coins = unspent.Transfers.Where(o => !o.Spent).ToList();
            await ThawLeftoversAsync(wanted, coins, listed, ct).ConfigureAwait(false);
            if (ChosenCoinsProblem(wanted, coins) is { } problem)
            {
                throw new InvalidOperationException(problem);
            }

            try
            {
                foreach (OwnedOutput coin in coins)
                {
                    // A coin without a key image cannot be frozen; if the payment uses it, the check below rejects the payment.
                    if (coin.Frozen || wanted.Contains(coin.KeyImage) || !Vault.SlotContent.IsKeyImage(coin.KeyImage))
                    {
                        continue;
                    }

                    heldBack.Add(coin.KeyImage); // recorded first, because a freeze whose reply is lost may still have happened
                    await TrustedRpc.FreezeAsync(coin.KeyImage, ct).ConfigureAwait(false);
                }
            }
            catch (MoneroRpcClient.MoneroRpcException ex)
            {
                throw new InvalidOperationException("Xrypt could not keep your other coins out of this payment, so nothing was built. Try again.", ex);
            }

            T built = await build().ConfigureAwait(false);
            IReadOnlyList<string> spent = spentOf(built);
            if (spent.Count == 0)
            {
                throw new InvalidOperationException(
                    "The wallet backend did not report which coins this payment spends, so Xrypt cannot confirm it uses only the coins you chose. Nothing was sent.");
            }

            if (!spent.All(wanted.Contains))
            {
                throw new InvalidOperationException("The payment the wallet built would have spent a coin you did not choose, so it was discarded. Nothing was sent.");
            }

            return built;
        }
        finally
        {
            try
            {
                await ThawHeldAsync(heldBack, listed).ConfigureAwait(false);
            }
            finally
            {
                _freezeGate.Release(); // released whatever the thaw did, since a held gate would block every freeze, thaw and refresh
            }
        }
    }

    /// <summary>Thaws chosen coins left frozen by an earlier build whose thaw was lost: frozen in the backend, absent from
    /// the vault list and not frozen by this backend. The user never froze them, so they are thawed here, under the gate
    /// the caller holds, instead of being rejected as frozen. A coin that does not thaw stays frozen and is rejected.</summary>
    private async Task ThawLeftoversAsync(HashSet<string> want, List<OwnedOutput> coins, HashSet<string> listed, CancellationToken ct)
    {
        foreach (OwnedOutput coin in coins)
        {
            if (!coin.Frozen || !want.Contains(coin.KeyImage) || listed.Contains(coin.KeyImage) || IsFrozenOrFreezingHere(coin.KeyImage))
            {
                continue;
            }

            try
            {
                await TrustedRpc.ThawAsync(coin.KeyImage, ct).ConfigureAwait(false);
                coin.Frozen = false;
            }
            catch (MoneroRpcClient.MoneroRpcException)
            {
                // the coin stays frozen and the frozen check below rejects it
            }
        }
    }

    /// <summary>Returns why the chosen coins cannot all be spent now, or null. Each one has to be an unspent coin of the
    /// account, not frozen, and past its 10 confirmations.</summary>
    internal static string? ChosenCoinsProblem(IReadOnlySet<string> chosen, IReadOnlyList<OwnedOutput> coins)
    {
        foreach (string keyImage in chosen)
        {
            OwnedOutput? coin = coins.FirstOrDefault(c => c.KeyImage == keyImage);
            if (coin is null)
            {
                return "A coin you chose is no longer in this account (it was spent, or a chain reorganization removed it). Choose again.";
            }

            if (coin.Frozen)
            {
                return "A coin you chose is frozen. Unfreeze it on the Coins tab, or choose a different coin.";
            }

            if (!coin.Unlocked)
            {
                return "A coin you chose is still maturing (it needs 10 confirmations, about 20 minutes). Choose a different coin, or wait.";
            }
        }

        return null;
    }

    /// <summary>Thaws the coins frozen for one build, each with its own time limit, so a build canceled by a lock still thaws
    /// them while the backend runs. Coins in the vault list stay frozen. A failed thaw does not stop the others (the next
    /// refresh handles what remains); only an exited backend ends the loop. It never throws.</summary>
    private async Task ThawHeldAsync(IReadOnlyList<string> held, HashSet<string> listed)
    {
        foreach (string keyImage in held)
        {
            if (listed.Contains(keyImage) || IsConfirmedFrozenHere(keyImage))
            {
                continue; // deliberately frozen
            }

            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                ThawCheckForTesting?.Invoke(keyImage);
                await TrustedRpc.ThawAsync(keyImage, deadline.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Log.WarnOnce("coin-choice-thaw", "A coin frozen for a moment is still frozen. The next refresh thaws it.");
                if (BackendGone())
                {
                    return; // the freezes ended with the backend
                }
            }
        }
    }

    /// <summary>Gets or sets a test hook that runs before each post-build thaw and can throw as the backend process check can.</summary>
    internal Action<string>? ThawCheckForTesting { get; set; }

    private bool BackendGone()
    {
        try
        {
            return BackendExited;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return true; // an unreadable process will not receive a thaw either
        }
    }

    /// <summary>
    /// Stores the open wallet, closes it in its backend and reads its files from the session folder, so a later backend
    /// can resume from them (<see cref="OpenAsync(WalletCredentials, WalletFiles?, CancellationToken)"/>). The service is
    /// closed afterwards. Returns null when no wallet is open or it runs without a node. A scan step in progress completes first, so callers bound
    /// the wait through <paramref name="ct"/>. The caller disposes the files.
    /// </summary>
    public async Task<WalletFiles?> TakeFilesAsync(CancellationToken ct = default)
    {
        MoneroProcessManager? backend = _proc;
        if (_options.Offline || _rpc is null || backend?.SessionDirectory is not { } session || backend.HasProcessExited)
        {
            return null;
        }

        TakeProgress progress;
        lock (_lifecycle)
        {
            if (_take is null || !ReferenceEquals(_take.Rpc, _rpc))
            {
                _take = new TakeProgress(_rpc);
            }

            progress = _take;
        }

        WalletFiles files = await WhileOpenAsync(() => TakeClosedFilesAsync(
            c => TrustedRpc.StoreAsync(c),
            async c => (await TrustedRpc.GetAddressAsync(0, c).ConfigureAwait(false)).Address,
            c => TrustedRpc.CloseWalletAsync(c),
            Path.Combine(session, "wallet"),
            ReadPinnedAsync,
            progress,
            ct), ct).ConfigureAwait(false);
        await CloseCoreAsync().ConfigureAwait(false);
        return files;
    }

    /// <summary>
    /// Ends the backend without asking it for anything, because a node that does not answer holds it up, and returns the
    /// files it stored last for a later backend to resume from. The scan then goes on from that point, so what the wallet
    /// learned since is found again. Returns null when the files hold no scan (<see cref="HasStoredScan"/>) or cannot be
    /// read. The service is closed afterwards. The caller disposes the files.
    /// </summary>
    /// <param name="address">The main address of the open wallet.</param>
    /// <param name="ct">Cancels the wait and the read; the backend is ended all the same.</param>
    public async Task<WalletFiles?> EndAndTakeStoredAsync(string address, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        MoneroProcessManager? backend = _proc;
        bool isStored = HasStoredScan || (_take is { Address: not null } take && ReferenceEquals(take.Rpc, _rpc));
        backend?.KillNow();
        try
        {
            if (!isStored || backend?.SessionDirectory is not { } session)
            {
                return null;
            }

            // Read only once the process is gone: until then it can hold the keys file locked, or be about to replace one.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(StoredFilesTimeout);
            while (!backend.HasProcessExited)
            {
                await Task.Delay(50, deadline.Token).ConfigureAwait(false);
            }

            return await ReadWalletFilesAsync(Path.Combine(session, "wallet"), address, ReadPinnedAsync, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or OperationCanceledException)
        {
            Log.InfoOnce("sync-stored", "Sync progress of an ended backend could not be read: " + ex.GetType().Name);
            return null;
        }
        finally
        {
            await CloseCoreAsync().ConfigureAwait(false);
        }
    }

    /// <summary>How long an ended backend may take to exit and its files to be read.</summary>
    private static readonly TimeSpan StoredFilesTimeout = TimeSpan.FromSeconds(10);

    /// <summary>The steps of a take that already completed for the open backend, so a take that failed after closing the
    /// wallet reads the files again on the next call instead of storing a wallet that is no longer open.</summary>
    private TakeProgress? _take;

    /// <summary>Reads a session file into pinned memory off the calling thread.</summary>
    private static Task<byte[]> ReadPinnedAsync(string path, CancellationToken ct) =>
        Task.Run(() => KeptWalletFiles.ReadPinned(path), ct);

    /// <summary>Records how far a take of the files of one backend went.</summary>
    internal sealed class TakeProgress(object? rpc = null)
    {
        /// <summary>Gets the client of the backend this take belongs to.</summary>
        public object? Rpc { get; } = rpc;

        /// <summary>Gets or sets the main address, noted once the wallet was stored.</summary>
        public string? Address { get; set; }

        /// <summary>Gets or sets whether a close of the wallet was sent.</summary>
        public bool IsCloseSent { get; set; }

        /// <summary>Gets or sets whether the wallet is known to be closed in its backend.</summary>
        public bool IsClosed { get; set; }
    }

    /// <summary>Stores the wallet, notes its main address, closes it and only then reads its files. An open wallet keeps
    /// its keys file locked (on Windows no other process can read it), and the lock ends when the wallet closes.</summary>
    internal static Task<WalletFiles> TakeClosedFilesAsync(
        Func<CancellationToken, Task> store,
        Func<CancellationToken, Task<string>> address,
        Func<CancellationToken, Task> closeWallet,
        string walletDir,
        Func<string, CancellationToken, Task<byte[]>> read,
        CancellationToken ct) =>
        TakeClosedFilesAsync(store, address, closeWallet, walletDir, read, new TakeProgress(), ct);

    /// <summary>Works like the overload without <paramref name="progress"/>, and skips the steps a failed earlier take
    /// already completed. After a failed read the wallet is closed in its backend, so the next call reads the files
    /// again. A close that was sent but did not answer may have closed the wallet anyway, so a second failure of the
    /// close is passed over and the read decides (an open wallet keeps its keys file locked).</summary>
    internal static async Task<WalletFiles> TakeClosedFilesAsync(
        Func<CancellationToken, Task> store,
        Func<CancellationToken, Task<string>> address,
        Func<CancellationToken, Task> closeWallet,
        string walletDir,
        Func<string, CancellationToken, Task<byte[]>> read,
        TakeProgress progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(progress);
        if (progress.Address is null)
        {
            await store(ct).ConfigureAwait(false);
            progress.Address = await address(ct).ConfigureAwait(false);
        }

        if (!progress.IsClosed)
        {
            bool isRetry = progress.IsCloseSent;
            progress.IsCloseSent = true;
            try
            {
                await closeWallet(ct).ConfigureAwait(false);
            }
            catch (Exception) when (isRetry && !ct.IsCancellationRequested)
            {
                // The earlier close may have gone through. On Windows the read below fails while the wallet is still
                // open, and elsewhere it reads the files as they were stored.
            }

            progress.IsClosed = true;
        }

        return await ReadWalletFilesAsync(walletDir, progress.Address, read, ct).ConfigureAwait(false);
    }

    /// <summary>Reads the keys file and then the cache of the wallet in <paramref name="walletDir"/>. If the cache cannot be
    /// read, the keys are zeroed before the failure propagates, so no copy remains.</summary>
    internal static async Task<WalletFiles> ReadWalletFilesAsync(string walletDir, string address, Func<string, CancellationToken, Task<byte[]>> read, CancellationToken ct)
    {
        byte[] keys = await read(Path.Combine(walletDir, MoneroProcessManager.WalletFileName + ".keys"), ct).ConfigureAwait(false);
        try
        {
            byte[] cache = await read(Path.Combine(walletDir, MoneroProcessManager.WalletFileName), ct).ConfigureAwait(false);
            return new WalletFiles(keys, cache, address);
        }
        catch
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(keys);
            throw;
        }
    }

    /// <summary>Kills the backend process immediately without waiting, because the computer is about to sleep.
    /// <see cref="CloseAsync"/> still follows to shred the files. It may be called from any thread, with or without a backend.</summary>
    public void KillBackendNow()
    {
        _proc?.KillNow();
        lock (_lifecycle)
        {
            // The password held for the second read must not reach a hibernation file. PoolReadDue stays, so
            // nothing is taken for read; the lock that follows drops it.
            _poolRead?.Dispose();
        }
    }

    /// <summary>Kills every backend this program runs without waiting: those of open wallets, of wallets still opening, and
    /// the short-lived ones behind add-wallet, create and restore checks, since the computer is about to sleep and each
    /// holds keys. Their <see cref="CloseAsync"/> or disposal still follows to shred the files. It may be called from any
    /// thread, whether or not a backend runs.</summary>
    public static void KillAllBackendsNow() => MoneroProcessManager.KillAllNow();

    public Task CloseAsync() => CloseCoreAsync();

    /// <summary>Closes the wallet and starts a new generation, so an open still starting under an older generation stops
    /// its own backend instead of publishing it (see <see cref="PublishOrStopAsync"/>). Returns the new generation.</summary>
    private async Task<int> CloseCoreAsync()
    {
        MoneroRpcClient? rpc;
        MoneroProcessManager? backend;
        int generation;
        lock (_lifecycle)
        {
            generation = ++_generation;
            rpc = _rpc;
            backend = _proc;
            _rpc = null;
            _proc = null;
            _take = null;
            _poolRead?.Dispose();
            _poolRead = null;
            _switchedTo = null;
            _daemon = string.Empty;
            Resumed = false;
            HasStoredScan = false;
        }

        lock (_freezeSync)
        {
            _frozenConfirmed.Clear();
            _freezingInFlight.Clear();
        }

        try
        {
            rpc?.Dispose();
        }
        catch { /* best effort */ }

        if (backend is not null)
        {
            await backend.DisposeAsync().ConfigureAwait(false);
        }

        return generation;
    }

    public async ValueTask DisposeAsync() => await CloseAsync().ConfigureAwait(false);
}

/// <summary>Reports that monero-wallet-rpc closed the wallet to read the waiting transactions again and did not open it
/// again, so no wallet is open in the backend.</summary>
public sealed class WalletReopenException(Exception inner)
    : Exception("The wallet did not open again in monero-wallet-rpc.", inner);

/// <summary>Describes a wallet made by <see cref="MoneroWalletService.GenerateNewWalletAsync"/>: its 25 words, the height
/// to scan from and its primary address (for the words without a seed offset).</summary>
public sealed record GeneratedSeed(string Mnemonic, ulong RestoreHeight, string PrimaryAddress);
