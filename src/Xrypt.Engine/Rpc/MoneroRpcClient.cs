using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Talks JSON-RPC 2.0 to a running monero-wallet-rpc instance. The wallet-rpc child requires HTTP Digest
/// authentication with random per-session credentials (see <see cref="MoneroProcessManager"/>); without it, anything
/// that can reach loopback could send requests, including a web page through a cross-origin simple POST or DNS
/// rebinding, and the latter can read responses such as the seed returned by query_key. Amounts are in atomic units,
/// where 1 XMR equals 1e12 units.
/// </summary>
public sealed class MoneroRpcClient : IDisposable
{
    public const ulong AtomicUnitsPerXmr = 1_000_000_000_000;

    private readonly HttpClient _http;
    private readonly PinCheck? _serverCheck;
    private readonly Func<MoneroRpcClient> _another;
    private readonly CancellationTokenSource _ended = new(); // canceled by Dispose
    private int _id;

    /// <summary>Gets whether a handshake refused the server's certificate (another certificate than the pinned one, or
    /// none), which means something other than the session's wallet-rpc answered on the port.</summary>
    internal bool ServerCertificateRefused => _serverCheck?.Refused is not null;

    public MoneroRpcClient(Uri endpoint, string? rpcUser = null, string? rpcPassword = null)
        : this(endpoint, string.IsNullOrEmpty(rpcUser) ? null : new NetworkCredential(rpcUser, rpcPassword))
    {
    }

    public MoneroRpcClient(Uri endpoint, NetworkCredential? credential)
        : this(endpoint, credential, serverPin: null)
    {
    }

    /// <summary>Creates a client that accepts the https:// server at <paramref name="endpoint"/> only when its leaf
    /// certificate is <paramref name="serverPin"/> (<see cref="NodePin"/>), whatever its chain, name or dates. The
    /// wallet-rpc child of a session serves its RPC with a certificate made for that session
    /// (<see cref="MoneroProcessManager"/>), so a process that took its port cannot complete the handshake and
    /// receives no request at all.</summary>
    /// <param name="clientCertificate">The certificate this client shows, for a server that asks for one. It stays the
    /// caller's to dispose, after the client.</param>
    internal MoneroRpcClient(Uri endpoint, NetworkCredential? credential, string? serverPin,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCertificate = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        _another = () => new MoneroRpcClient(endpoint, credential, serverPin, clientCertificate) { CalledForTesting = CalledForTesting };
        var handler = new SocketsHttpHandler
        {
            // Loopback traffic that can carry a seed is never sent through a system or environment proxy.
            UseProxy = false,
            AllowAutoRedirect = false,
        };

        if (serverPin is not null)
        {
            if (!NodePin.IsPin(serverPin) || endpoint.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException("A server pin needs an https:// endpoint and 64 lower-case hex digits.", nameof(serverPin));
            }

            var check = new PinCheck(serverPin);
            _serverCheck = check;
            handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, _) => check.Accept(certificate);
            if (clientCertificate is not null)
            {
                handler.SslOptions.LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCertificate;
            }
        }

        if (credential is not null)
        {
            // Only Digest is registered, so a server that issues a Basic challenge (which monero-wallet-rpc does not)
            // never receives the password in clear text. There is no PreAuthenticate: .NET pre-authenticates Basic only,
            // so every call is sent once without Authorization, answered with a 401 challenge and sent again with the
            // Digest answer. Digest authenticates only the client, so the session client also pins the server's
            // certificate (above), and MoneroProcessManager makes every connection after the port owner check.
            handler.Credentials = new CredentialCache { { endpoint, "Digest", credential } };
        }

        _http = new HttpClient(handler)
        {
            BaseAddress = endpoint,
            Timeout = TimeSpan.FromMinutes(5),
        };
    }

    // The monero-wallet-rpc parser answers "params": null with -32600 Invalid Request, so the field is left out when
    // there are no parameters, and null properties are dropped from params objects. String values are written in
    // memory owned by this client, because a seed passphrase containing a quote or an accent would otherwise pass
    // through a pooled buffer, and as raw UTF-8, because wallet-rpc decodes an escaped character above U+FFFF
    // differently from every other Monero wallet (SensitiveJson.WriteRpcString).
    private static readonly JsonSerializerOptions RpcJson = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new SensitiveJson.RpcStringConverter() },
    };

    /// <summary>
    /// Carries a seed offset into a request in the form Xrypt 1.0.2 and earlier sent it, so a stored wallet keeps
    /// opening to the same wallet: a character above U+FFFF arrives at wallet-rpc as two 3-byte sequences, while every
    /// other character is plain UTF-8, as anywhere else. New seed passphrases and imported offsets with such a
    /// character are refused (<see cref="Money.PassphrasePolicy"/>), so for every offset the program accepts now, the
    /// bytes are the ones any Monero wallet derives from.
    /// </summary>
    [JsonConverter(typeof(SeedOffsetConverter))]
    private sealed class SeedOffset(string? text, CharSecret? secret)
    {
        public ReadOnlySpan<char> Span => secret is not null ? secret.Span : (text ?? string.Empty).AsSpan();
    }

    private sealed class SeedOffsetConverter : JsonConverter<SeedOffset>
    {
        public override SeedOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("Secrets are write-only and cannot be deserialized.");

        public override void Write(Utf8JsonWriter writer, SeedOffset value, JsonSerializerOptions options) =>
            SensitiveJson.WriteRpcString(writer, value.Span, earlierSurrogateForm: true);
    }

    // Reject null in non-nullable result properties before it replaces an initialized collection.
    // Optional fields still accept null. CallAsync maps JsonException to an RPC error.
    internal static JsonSerializerOptions ResponseJson { get; } = new() { RespectNullableAnnotations = true };

    private sealed class RpcResponse<T>
    {
        [JsonPropertyName("result")] public T? Result { get; set; }
        [JsonPropertyName("error")] public RpcError? Error { get; set; }
    }

    /// <summary>Stands for a result the caller ignores. It keeps nothing, because restore_deterministic_wallet returns
    /// the seed, which a JsonElement would otherwise hold on to.</summary>
    private struct RpcAck
    {
    }

    private sealed class RpcError
    {
        [JsonPropertyName("code")] public int Code { get; set; }
        [JsonPropertyName("message")] public string Message { get; set; } = "";
    }

    /// <summary>Reports an error from monero-wallet-rpc or from the exchange with it. <see cref="Exception.Message"/>
    /// names the method and gives the backend's error text, and may be shown and logged; <see cref="Diagnostics"/>
    /// holds the redacted request and response for debugging.</summary>
    public sealed class MoneroRpcException(int code, string message, string? diagnostics = null)
        : Exception($"monero-wallet-rpc error {code}: {message}")
    {
        public int Code { get; } = code;

        /// <summary>
        /// Gets the method and a redacted excerpt of the response. <see cref="LogScrubber"/> has masked seeds,
        /// passwords and keys, but destination addresses, amounts and restore heights can remain, which would be
        /// enough to tie a persistent log line to one particular wallet in the vault. It is therefore kept out of
        /// <see cref="Exception.Message"/> and never written to the program log.
        /// </summary>
        public string Diagnostics { get; } = diagnostics ?? string.Empty;
    }

    /// <summary>The response size limit in bytes. The largest responses (get_transfers and incoming_transfers) use
    /// under a kilobyte per entry, so this allows a few hundred thousand entries while stopping an endless response
    /// before it exhausts memory.</summary>
    internal const int MaxResponseBytes = 256 * 1024 * 1024;

    /// <summary>The response size limit for get_version, whose real answer is a few dozen bytes. It is called before
    /// the port owner has been verified, so the responder may be another program.</summary>
    internal const int MaxVersionResponseBytes = 64 * 1024;

    /// <summary>Sets a shorter time limit for a call. Tests only.</summary>
    internal TimeSpan TimeoutForTesting { init => _http.Timeout = value; }

    /// <summary>Gets what is told the name of each method called (<see cref="WalletRpcOptions.CalledForTesting"/>).</summary>
    internal Action<string>? CalledForTesting { get; init; }

    /// <summary>How often a call that was answered 401 is sent again. wallet-rpc keeps the login challenge per connection,
    /// and with several calls beside each other the client can answer it on another one, so a right login is refused now
    /// and then. wallet-rpc checks the login before it runs a call, so a refused call did nothing, whatever it asks for.</summary>
    internal const int MaxResends = 2;

    public Task<T> CallAsync<T>(string method, object? @params = null, CancellationToken ct = default) =>
        CallLimitedAsync<T>(method, @params, MaxResponseBytes, MaxResends, ct);

    /// <summary>Makes the call within the time limit of the client. Running into the limit is a
    /// <see cref="TimeoutException"/>, so a caller does not take it for its own cancellation (a lock) and say nothing.</summary>
    private async Task<T> CallLimitedAsync<T>(string method, object? @params, int maxResponseBytes, int resends, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(_http.Timeout);
        try
        {
            return await CallCoreAsync<T>(method, @params, maxResponseBytes, resends, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested && (deadline.IsCancellationRequested || ex.InnerException is TimeoutException))
        {
            throw new TimeoutException($"{method}: the wallet backend took too long to answer.", ex);
        }
    }

    /// <summary>The length of the id that <see cref="CoverAsync"/> sends: with the header of the request and of the answer, more
    /// than the buffers of a connection hold (4096 bytes each in .NET).</summary>
    internal const int CoverLength = 4096;

    /// <summary>How long <see cref="CoverAsync"/> may keep the caller waiting.</summary>
    private static readonly TimeSpan CoverTime = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Makes a call whose request or answer carries a seed, a private key or a wallet password. On the way it passes through
    /// buffers of the HTTP connection and of the system's TLS library. They are not cleared, and keep it until something at least
    /// as long takes the same way, which after a lock nothing does. So the call has a connection of its own, which no other call
    /// can take in between, and something longer follows over it before it is closed. Nothing is overwritten from here, since
    /// a buffer may still be in use.
    /// </summary>
    private async Task<T> CallWithSecretAsync<T>(string method, object? @params, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_ended.IsCancellationRequested, this);
        using var until = CancellationTokenSource.CreateLinkedTokenSource(ct, _ended.Token);
        using MoneroRpcClient own = _another();
        try
        {
            return await own.CallAsync<T>(method, @params, until.Token).ConfigureAwait(false);
        }
        finally
        {
            await own.CoverAsync(until.Token).ConfigureAwait(false);
        }
    }

    /// <summary>Asks for the version with a long id, which wallet-rpc repeats in its answer. A failure changes nothing for the
    /// call before it.</summary>
    private async Task CoverAsync(CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(CoverTime);
        try
        {
            await CallCoreAsync<RpcAck>("get_version", null, MaxVersionResponseBytes, MaxResends, limit.Token, new string('0', CoverLength)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or HttpRequestException or MoneroRpcException)
        {
            // The connection is gone, and what it left stays until its memory is used again.
        }
    }

    /// <summary>Clears the array of each size that the shared pool would hand to this thread next. The TLS stream decrypts an
    /// answer in such an array and returns it as it is, on the thread that then goes on here. One in use elsewhere is not in the
    /// pool.</summary>
    private static void ClearPooledAnswer()
    {
        for (int size = 4096; size <= 65536; size *= 2)
        {
            byte[] array = ArrayPool<byte>.Shared.Rent(size);
            Array.Clear(array);
            ArrayPool<byte>.Shared.Return(array);
        }
    }

    private async Task<T> CallCoreAsync<T>(string method, object? @params, int maxResponseBytes, int resends, CancellationToken ct, string? id = null)
    {
        // The JSON-RPC envelope is written by hand so the bytes on the wire are exactly the ones wallet-rpc accepts.
        // Requests carry seeds, keys and wallet passwords, and responses can carry a seed, so both live in memory
        // that this client owns and zeroes after the call. They never become strings and never use a pooled buffer,
        // which the runtime returns to the pool without clearing.
        CalledForTesting?.Invoke(method);
        id ??= Interlocked.Increment(ref _id).ToString(CultureInfo.InvariantCulture);
        using var request = new SensitiveWriter();
        WriteRequest(request, id, method, @params);

        async Task<HttpResponseMessage> SendAsync()
        {
            using var content = new ByteArrayContent(request.UnsafeArray, 0, request.WrittenCount);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
            using var message = new HttpRequestMessage(HttpMethod.Post, "/json_rpc") { Content = content };
            return await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }

        // Only the headers are awaited here, and the body is read into this client's own buffer, since a buffered
        // response would sit in a pooled one. The deadline of the caller keeps the client timeout over the whole call.
        HttpResponseMessage answer = await SendAsync().ConfigureAwait(false);
        for (int resent = 0; answer.StatusCode == HttpStatusCode.Unauthorized && resent < resends; resent++)
        {
            answer.Dispose();
            answer = await SendAsync().ConfigureAwait(false);
        }

        using HttpResponseMessage reply = answer;
        using var response = new SensitiveWriter();
        bool isComplete;
        try
        {
            isComplete = reply.Content.Headers.ContentLength is not { } declared || declared <= maxResponseBytes;
            isComplete = isComplete && await ReadBodyAsync(reply.Content, response, maxResponseBytes, ct).ConfigureAwait(false);
            ClearPooledAnswer();
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not HttpRequestException)
        {
            // reported as a connection-level failure, as a buffered read would report it
            throw new HttpRequestException($"{method}: the response could not be read.", ex);
        }

        if (!isComplete)
        {
            throw new MoneroRpcException(-32603, $"{method}: the backend response is too large to read");
        }

        int bomLength = response.WrittenSpan.StartsWith(Utf8Bom) ? Utf8Bom.Length : 0;
        ReadOnlySpan<byte> raw = response.WrittenSpan[bomLength..];

        // Secrets in the request (seed, offset, passwords) or echoed in the response must not reach anything shown or
        // logged, so the request is identified by its method alone and the response is redacted. The response is
        // decoded to text only on the error path, because as a string a reply such as the one from
        // restore_deterministic_wallet, which repeats the seed, would stay in memory that cannot be wiped.
        string Diagnostics()
        {
            string rawText = string.Empty;
            try { rawText = System.Text.Encoding.UTF8.GetString(response.WrittenSpan[bomLength..]); } catch { }
            return $"Sent: {method} Got: {Trim(LogScrubber.Redact(rawText))}";
        }

        if (!reply.IsSuccessStatusCode)
        {
            throw new MoneroRpcException((int)reply.StatusCode,
                $"{method}: HTTP {(int)reply.StatusCode} {reply.ReasonPhrase}", Diagnostics());
        }

        RpcResponse<T>? body;
        try
        {
            body = JsonSerializer.Deserialize<RpcResponse<T>>(raw, ResponseJson);
        }
        catch (System.Text.Json.JsonException)
        {
            throw new MoneroRpcException(-32700, $"{method}: the backend sent invalid JSON", Diagnostics());
        }

        if (body is null)
        {
            throw new MoneroRpcException(-32603, $"{method}: the response was empty", Diagnostics());
        }

        if (body.Error is { } error)
        {
            throw new MoneroRpcException(error.Code, $"{method}: {error.Message}", Diagnostics());
        }

        if (body.Result is null)
        {
            throw new MoneroRpcException(-32603, $"{method}: the response held no result", Diagnostics());
        }

        return body.Result;
    }

    private static ReadOnlySpan<byte> Utf8Bom => [0xEF, 0xBB, 0xBF];

    /// <summary>Writes the JSON-RPC request <c>{"jsonrpc":"2.0","id":"N","method":"M","params":{...}}</c>, with null
    /// properties left out of params.</summary>
    internal static void WriteRequest(SensitiveWriter into, string id, string method, object? @params)
    {
        using var writer = new Utf8JsonWriter(into);
        writer.WriteStartObject();
        writer.WriteString("jsonrpc", "2.0");
        writer.WriteString("id", id);
        writer.WriteString("method", method);
        if (@params is not null)
        {
            writer.WritePropertyName("params");
            JsonSerializer.Serialize(writer, @params, @params.GetType(), RpcJson);
        }

        writer.WriteEndObject();
        writer.Flush();
    }

    /// <summary>Copies the body into <paramref name="into"/>, up to <paramref name="limit"/> bytes. Returns false, and
    /// stops reading, when the body is longer.</summary>
    private static async Task<bool> ReadBodyAsync(HttpContent content, SensitiveWriter into, int limit, CancellationToken ct)
    {
        using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        while (true)
        {
            int room = limit - into.WrittenCount;
            if (room == 0)
            {
                return await stream.ReadAsync(new byte[1], ct).ConfigureAwait(false) == 0; // at the limit, a single extra byte means too long
            }

            Memory<byte> free = into.GetMemory(Math.Min(16 * 1024, room));
            int read = await stream.ReadAsync(free[..Math.Min(free.Length, room)], ct).ConfigureAwait(false);
            if (read == 0)
            {
                return true;
            }

            into.Advance(read);
        }
    }

    private static string Trim(string s) => string.IsNullOrEmpty(s) ? "(empty)" : s.Substring(0, Math.Min(300, s.Length));

    // Typed wrappers for the methods the program uses.

    public Task<GetBalanceResult> GetBalanceAsync(uint accountIndex = 0, CancellationToken ct = default) =>
        CallAsync<GetBalanceResult>("get_balance", new { account_index = accountIndex }, ct);

    /// <summary>Returns every address created in an account, with index 0 as the account's main address, together
    /// with labels and whether each has received funds.</summary>
    public Task<GetAddressResult> GetAddressAsync(uint accountIndex = 0, CancellationToken ct = default) =>
        CallAsync<GetAddressResult>("get_address", new { account_index = accountIndex }, ct);

    public Task<CreateAddressResult> CreateSubaddressAsync(uint accountIndex = 0, string label = "", CancellationToken ct = default) =>
        CallAsync<CreateAddressResult>("create_address", new { account_index = accountIndex, label }, ct);

    /// <summary>Creates <paramref name="count"/> subaddresses in one call, which restores the number a wallet had
    /// issued before it was locked.</summary>
    public Task<CreateAddressResult> CreateSubaddressesAsync(uint accountIndex, uint count, CancellationToken ct = default) =>
        CallAsync<CreateAddressResult>("create_address", new { account_index = accountIndex, count, label = "" }, ct);

    public Task LabelAddressAsync(uint accountIndex, uint addressIndex, string label, CancellationToken ct = default) =>
        CallAsync<JsonElement>("label_address", new { index = new { major = accountIndex, minor = addressIndex }, label }, ct);

    /// <summary>Returns the accounts with their balances and labels.</summary>
    public Task<GetAccountsResult> GetAccountsAsync(CancellationToken ct = default) =>
        CallAsync<GetAccountsResult>("get_accounts", new { }, ct);

    public Task<CreateAccountResult> CreateAccountAsync(string label = "", CancellationToken ct = default) =>
        CallAsync<CreateAccountResult>("create_account", new { label }, ct);

    public Task LabelAccountAsync(uint accountIndex, string label, CancellationToken ct = default) =>
        CallAsync<JsonElement>("label_account", new { account_index = accountIndex, label }, ct);

    /// <summary>Signs a message with the spend key, which proves control of the address, or with the view key when
    /// <paramref name="signatureType"/> is "view".</summary>
    public Task<SignResult> SignAsync(string data, uint accountIndex = 0, uint addressIndex = 0, string signatureType = "spend", CancellationToken ct = default) =>
        CallAsync<SignResult>("sign", new { data, account_index = accountIndex, address_index = addressIndex, signature_type = signatureType }, ct);

    public async Task<VerifyResult> VerifyAsync(string data, string address, string signature, CancellationToken ct = default)
    {
        await RequireAddressAsync(address, ct).ConfigureAwait(false);
        return await CallAsync<VerifyResult>("verify", new { data, address, signature }, ct).ConfigureAwait(false);
    }

    /// <summary>Refuses text that is not an address of the open wallet's network. The verify, transfer and sweep_all calls
    /// take such text for an OpenAlias name and look it up in DNS themselves, past Tor, the proxy and --offline, so every
    /// caller of those three asks here first. validate_address uses the same parser and, without allow_openalias, looks
    /// nothing up.</summary>
    private async Task RequireAddressAsync(string address, CancellationToken ct)
    {
        ValidateAddressResult result = await CallAsync<ValidateAddressResult>(
            "validate_address", new { address, any_net_type = false, allow_openalias = false }, ct).ConfigureAwait(false);
        if (!result.Valid)
        {
            throw new MoneroRpcException(WrongAddressCode, "invalid address"); // the code wallet-rpc gives for it
        }
    }

    private const int WrongAddressCode = -2;

    /// <summary>Creates a proof that the wallet holds at least <paramref name="amount"/> in
    /// <paramref name="accountIndex"/>, or, when <paramref name="amount"/> is null, a proof of the full balance of
    /// every account (<c>all = true</c>).</summary>
    public Task<SignResult> GetReserveProofAsync(ulong? amount, uint accountIndex, string message, CancellationToken ct = default) =>
        CallAsync<SignResult>("get_reserve_proof", amount is { } a
            ? new { all = false, account_index = accountIndex, amount = a, message }
            : (object)new { all = true, message }, ct);

    public Task<CheckReserveProofResult> CheckReserveProofAsync(string address, string message, string signature, CancellationToken ct = default) =>
        CallAsync<CheckReserveProofResult>("check_reserve_proof", new { address, message, signature }, ct);

    /// <summary>Returns one transaction of this wallet by id, across all accounts.</summary>
    public Task<GetTransferByTxidResult> GetTransferByTxidAsync(string txid, CancellationToken ct = default) =>
        CallAsync<GetTransferByTxidResult>("get_transfer_by_txid", new { txid }, ct);

    /// <summary>Checks again which outputs are spent, which repairs a balance that a bad node confused.</summary>
    public Task RescanSpentAsync(CancellationToken ct = default) =>
        CallAsync<JsonElement>("rescan_spent", null, ct);

    /// <summary>Moves the open wallet to another node without closing it. <paramref name="trusted"/> allows commands
    /// that tell the node more than it would otherwise learn (rescan_spent sends every key image). An https:// node
    /// that is read first (<see cref="NodeTrust.ReadsFirst"/>) is refused; use the overload with a trust.</summary>
    public Task SetDaemonAsync(string address, bool trusted, CancellationToken ct = default) =>
        SetDaemonAsync(address, trusted, NodeTrust.For(address, storedPin: null, skipped: false), ct);

    /// <summary>Moves the open wallet to another node under <paramref name="trust"/>: a pinned node is pinned
    /// (<c>ssl_allowed_fingerprints</c>, never <c>ssl_allow_any_cert</c>), a node the user chose not to check is not
    /// checked, and a node still to be read first is refused, since only a launch reads a certificate first.</summary>
    public Task SetDaemonAsync(string address, bool trusted, NodeTrust trust, CancellationToken ct = default) =>
        CallAsync<JsonElement>("set_daemon", SetDaemonParameters(address, trusted, trust), ct);

    /// <summary>
    /// Returns the parameters of <c>set_daemon</c>. The monero-wallet-rpc release Xrypt installs (probed with 0.18.5.4,
    /// specs/pin-probe/probe-109.sh) applies <c>ssl_allowed_fingerprints</c> to the running wallet as hex SHA-256 of the
    /// leaf: the right pin connects, another certificate is refused, and <c>ssl_allow_any_cert = true</c> next to a pin
    /// switches the pin off. So a pinned node is sent its pin with <c>ssl_allow_any_cert = false</c>, and
    /// <c>ssl_allow_any_cert = true</c> goes only to an https:// node the launch path also leaves unchecked
    /// (<see cref="MoneroProcessManager.DaemonConnectionArguments"/>): one the user chose not to check, a loopback
    /// node, and an .onion or .i2p node. A clearnet https:// node that is neither pinned nor skipped is refused, as is
    /// the default value of <see cref="NodeTrust"/> (pinned without a pin).
    /// </summary>
    internal static object SetDaemonParameters(string address, bool trusted, NodeTrust trust)
    {
        if (!DaemonAddress.IsValid(address))
        {
            throw new ArgumentException("Daemon address must be a valid http(s) URL.", nameof(address));
        }

        address = address.Trim();
        string sslSupport = MoneroProcessManager.DaemonSslMode(address);
        if (trust.Kind == NodeTrustKind.Pinned)
        {
            if (!NodePin.IsPin(trust.Pin) || !NodePin.CanPin(address))
            {
                throw new ArgumentException("A certificate pin applies to an https:// node only and has 64 lower-case hex digits.", nameof(trust));
            }

            return new
            {
                address,
                trusted,
                ssl_support = sslSupport,
                ssl_allowed_fingerprints = new[] { trust.Pin },
                ssl_allow_any_cert = false,
            };
        }

        // The live call cannot read a certificate first. Never infer an opt-out from a URL.
        if (trust.Kind == NodeTrustKind.ReadFirst && NodeTrust.ReadsFirst(address))
        {
            throw new InvalidOperationException("Restart the wallet to check this node’s certificate.");
        }

        return new
        {
            address,
            trusted,
            ssl_support = sslSupport,
            ssl_allow_any_cert = MoneroProcessManager.DaemonSslAllowAnyCert(address),
        };
    }

    /// <summary>Returns the unspent outputs ("coins") of an account with their key images and frozen flags. A
    /// view-only wallet returns empty key images, because computing one requires the spend key.</summary>
    public Task<IncomingTransfersResult> GetUnspentOutputsAsync(uint accountIndex, CancellationToken ct = default) =>
        CallAsync<IncomingTransfersResult>("incoming_transfers", new { transfer_type = "available", account_index = accountIndex }, ct);

    /// <summary>Excludes the output from spending until <see cref="ThawAsync"/>; transfer and sweep_all skip it.</summary>
    public Task FreezeAsync(string keyImage, CancellationToken ct = default) =>
        CallAsync<JsonElement>("freeze", new { key_image = keyImage }, ct);

    public Task ThawAsync(string keyImage, CancellationToken ct = default) =>
        CallAsync<JsonElement>("thaw", new { key_image = keyImage }, ct);

    public Task<GetHeightResult> GetHeightAsync(CancellationToken ct = default) =>
        CallAsync<GetHeightResult>("get_height", null, ct);

    /// <summary>Returns the RPC version. It works with or without an open wallet and serves as the readiness probe.</summary>
    public Task<GetVersionResult> GetVersionAsync(CancellationToken ct = default) =>
        CallLimitedAsync<GetVersionResult>("get_version", null, MaxVersionResponseBytes, resends: 0, ct); // asked before the port owner is known, when a 401 means that another program holds the port

    public Task RefreshAsync(CancellationToken ct = default) =>
        CallAsync<JsonElement>("refresh", null, ct);

    /// <summary>Turns the wallet's timed refresh off or on; a refresh in progress still completes. It is off while a
    /// payment is built, so that no new coin appears between freezing the excluded coins and selecting inputs.</summary>
    public Task AutoRefreshAsync(bool enable, CancellationToken ct = default) =>
        CallAsync<JsonElement>("auto_refresh", new { enable }, ct);

    public async Task<TransferResult> TransferAsync(string address, ulong atomicAmount, uint priority = 0, CancellationToken ct = default)
    {
        await RequireAddressAsync(address, ct).ConfigureAwait(false);
        return await CallAsync<TransferResult>("transfer", new
        {
            destinations = new[] { new { amount = atomicAmount, address } },
            account_index = 0u,
            priority,
            get_tx_key = true,
        }, ct).ConfigureAwait(false);
    }

    /// <summary>Builds a transfer without broadcasting it (do_not_relay) and returns the exact fee and the signed
    /// transaction metadata. Nothing reaches the network until <see cref="RelayTxAsync"/> is called with that metadata,
    /// which lets the confirmation dialog show the real fee.</summary>
    public Task<TransferResult> PrepareTransferAsync(string address, ulong atomicAmount, uint priority = 0, CancellationToken ct = default) =>
        PrepareTransferAsync([(address, atomicAmount)], 0, priority, ct);

    /// <summary>Works like <see cref="PrepareTransferAsync(string, ulong, uint, CancellationToken)"/> for one or more
    /// destinations in a single transaction, spending from <paramref name="accountIndex"/>.</summary>
    public async Task<TransferResult> PrepareTransferAsync(IReadOnlyList<(string address, ulong atomic)> destinations, uint accountIndex, uint priority, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(destinations);
        foreach (string address in destinations.Select(d => d.address).Distinct(StringComparer.Ordinal))
        {
            await RequireAddressAsync(address, ct).ConfigureAwait(false);
        }

        return await CallAsync<TransferResult>("transfer", new
        {
            destinations = destinations.Select(d => new { amount = d.atomic, address = d.address }).ToArray(),
            account_index = accountIndex,
            priority,
            get_tx_key = true,
            do_not_relay = true,
            get_tx_metadata = true,
        }, ct).ConfigureAwait(false);
    }

    /// <summary>Broadcasts a transaction built earlier by <see cref="PrepareTransferAsync"/>. The fee is part of the
    /// signed transaction, so it cannot change between the two calls.</summary>
    public Task<RelayTxResult> RelayTxAsync(string txMetadata, CancellationToken ct = default) =>
        CallAsync<RelayTxResult>("relay_tx", new { hex = txMetadata }, ct);

    /// <summary>Builds the transactions that sweep the whole spendable balance to one address, without broadcasting
    /// them (do_not_relay). With many outputs a sweep spans several transactions, and each entry in the result lists is
    /// relayed separately. As with <see cref="PrepareTransferAsync"/>, discarding the result cancels everything.</summary>
    public Task<SweepAllResult> PrepareSweepAllAsync(string address, uint priority = 0, CancellationToken ct = default) =>
        PrepareSweepAllAsync(address, 0, priority, ct);

    // Without a subaddress list, wallet2 sweeps a single non-empty subaddress chosen at random (index 0 last), so
    // subaddr_indices_all is set to sweep every subaddress of account_index.
    public async Task<SweepAllResult> PrepareSweepAllAsync(string address, uint accountIndex, uint priority, CancellationToken ct = default)
    {
        await RequireAddressAsync(address, ct).ConfigureAwait(false);
        return await CallAsync<SweepAllResult>("sweep_all", new
        {
            address,
            account_index = accountIndex,
            subaddr_indices_all = true,
            priority,
            get_tx_keys = true,
            do_not_relay = true,
            get_tx_metadata = true,
        }, ct).ConfigureAwait(false);
    }

    public Task<GetTransfersResult> GetTransfersAsync(bool @in = true, bool @out = true, bool pending = true, CancellationToken ct = default) =>
        CallAsync<GetTransfersResult>("get_transfers", new { @in, @out, pending, pool = pending }, ct);

    /// <summary>Returns the history of one account: incoming, outgoing, pending, pool, and sends the network dropped.</summary>
    public Task<GetTransfersResult> GetTransfersAsync(uint accountIndex, CancellationToken ct = default) =>
        CallAsync<GetTransfersResult>("get_transfers", new { @in = true, @out = true, pending = true, pool = true, failed = true, account_index = accountIndex }, ct);

    /// <summary>Returns the history of every account at once, with the same kinds of transfer.</summary>
    public Task<GetTransfersResult> GetAllTransfersAsync(CancellationToken ct = default) =>
        CallAsync<GetTransfersResult>("get_transfers", new { @in = true, @out = true, pending = true, pool = true, failed = true, all_accounts = true }, ct);

    // Offline signing. No answer or error text of these calls is shown or logged as it is, because it can hold key images
    // (OfflineSigning replaces it).

    /// <summary>Returns every output the wallet received, encrypted by wallet-rpc with the private view key. Nothing is
    /// asked of the node.</summary>
    internal Task<ExportOutputsResult> ExportOutputsAsync(CancellationToken ct = default) =>
        CallAsync<ExportOutputsResult>("export_outputs", new { all = true }, ct);

    /// <summary>Loads outputs another copy of this wallet exported. A wallet that ever synced from a node refuses it.</summary>
    internal Task<ImportOutputsResult> ImportOutputsAsync(string outputs, CancellationToken ct = default) =>
        CallAsync<ImportOutputsResult>("import_outputs", new { outputs_data_hex = outputs }, ct);

    /// <summary>Returns the key image of every output the wallet knows, each with a signature that proves it.</summary>
    internal Task<ExportKeyImagesResult> ExportKeyImagesAsync(CancellationToken ct = default) =>
        CallAsync<ExportKeyImagesResult>("export_key_images", new { all = true }, ct);

    /// <summary>Loads key images into a watch-only wallet. Wallet-rpc sends all of them to the node in one request and
    /// refuses the call for a node it does not trust.</summary>
    internal Task<ImportKeyImagesResult> ImportKeyImagesAsync(IReadOnlyList<SignedKeyImage> images, CancellationToken ct = default) =>
        CallAsync<ImportKeyImagesResult>("import_key_images", new { offset = 0, signed_key_images = images }, ct);

    /// <summary>Decodes an unsigned transaction set from the outputs it really creates. A watch-only wallet refuses it.</summary>
    internal Task<DescribeTransferResult> DescribeTransferAsync(string unsignedSet, CancellationToken ct = default) =>
        CallAsync<DescribeTransferResult>("describe_transfer", new { unsigned_txset = unsignedSet }, ct);

    internal Task<SignTransferResult> SignTransferAsync(string unsignedSet, CancellationToken ct = default) =>
        CallAsync<SignTransferResult>("sign_transfer", new { unsigned_txset = unsignedSet, get_tx_keys = true }, ct);

    /// <summary>Broadcasts a set signed elsewhere. Repeating the call for the same set is safe.</summary>
    internal Task<SubmitTransferResult> SubmitTransferAsync(string signedSet, CancellationToken ct = default) =>
        CallAsync<SubmitTransferResult>("submit_transfer", new { tx_data_hex = signedSet }, ct);

    /// <summary>Returns the account and address index of an address of this wallet, matched by its public spend key alone.</summary>
    internal Task<AddressIndexResult> GetAddressIndexAsync(string address, CancellationToken ct = default) =>
        CallAsync<AddressIndexResult>("get_address_index", new { address }, ct);

    // Payment proofs based on the transaction key.

    /// <summary>Returns the transaction private key of an outgoing transaction. It can be shared to prove one payment
    /// and gives nobody the ability to spend.</summary>
    public Task<GetTxKeyResult> GetTxKeyAsync(string txid, CancellationToken ct = default) =>
        CallAsync<GetTxKeyResult>("get_tx_key", new { txid }, ct);

    /// <summary>Verifies a payment from its txid, transaction key and destination address, and returns the amount
    /// that address received and the confirmation count.</summary>
    public Task<CheckTxKeyResult> CheckTxKeyAsync(string txid, string txKey, string address, CancellationToken ct = default) =>
        CallAsync<CheckTxKeyResult>("check_tx_key", new { txid, tx_key = txKey, address }, ct);

    // Wallet lifecycle calls, also used when a seed is generated.

    /// <summary>Creates a new deterministic wallet and leaves it open. The server has to run with --wallet-dir and no
    /// open wallet.</summary>
    public Task CreateWalletAsync(string filename, string password, string language = "English", CancellationToken ct = default) =>
        CallWithSecretAsync<RpcAck>("create_wallet", new { filename, password, language }, ct);

    /// <summary>Restores a wallet from a 25-word seed on the running server. No daemon is needed, since scanning
    /// happens in the background afterwards, so opening a wallet does not depend on the node connection.</summary>
    public Task RestoreDeterministicWalletAsync(
        string filename, string password, string seed, ulong restoreHeight,
        string seedOffset = "", CancellationToken ct = default) =>
        CallWithSecretAsync<RpcAck>("restore_deterministic_wallet", new
        {
            filename,
            password,
            seed,
            restore_height = restoreHeight,
            seed_offset = new SeedOffset(seedOffset, null),
            autosave_current = true,
        }, ct);

    /// <summary>Works like <see cref="RestoreDeterministicWalletAsync(string, string, string, ulong, string, CancellationToken)"/>
    /// for a secure wallet. The file password and the seed offset go from pinned memory into the request without ever
    /// becoming strings, and the request bytes are identical.</summary>
    public Task RestoreDeterministicWalletAsync(
        string filename, CharSecret password, string seed, ulong restoreHeight,
        CharSecret seedOffset, CancellationToken ct = default) =>
        CallWithSecretAsync<RpcAck>("restore_deterministic_wallet", new
        {
            filename,
            password,
            seed,
            restore_height = restoreHeight,
            seed_offset = new SeedOffset(null, seedOffset),
            autosave_current = true,
        }, ct);

    /// <summary>Restores a wallet from its keys; an empty <paramref name="spendKey"/> gives a view-only wallet. Like
    /// restore_deterministic_wallet, it needs no daemon.</summary>
    public Task<GenerateFromKeysResult> GenerateFromKeysAsync(
        string filename, string password, string address, string viewKey, string spendKey, ulong restoreHeight, CancellationToken ct = default) =>
        CallWithSecretAsync<GenerateFromKeysResult>("generate_from_keys", new
        {
            filename,
            password,
            address,
            viewkey = viewKey,
            spendkey = spendKey ?? "",
            restore_height = restoreHeight,
            autosave_current = true,
        }, ct);

    /// <summary>Returns a key of the open wallet, where key_type is "mnemonic", "view_key" or "spend_key".</summary>
    public Task<QueryKeyResult> QueryKeyAsync(string keyType, CancellationToken ct = default) =>
        CallWithSecretAsync<QueryKeyResult>("query_key", new { key_type = keyType }, ct);

    public Task CloseWalletAsync(CancellationToken ct = default) =>
        CallAsync<RpcAck>("close_wallet", null, ct);

    /// <summary>Opens a wallet file from --wallet-dir. Loading verifies that the secret keys belong to the address
    /// (wallet2::load_keys), a check that generating from keys skips.</summary>
    public Task OpenWalletAsync(string filename, string password, CancellationToken ct = default) =>
        CallWithSecretAsync<RpcAck>("open_wallet", new { filename, password }, ct);

    /// <summary>Works like <see cref="OpenWalletAsync(string, string, CancellationToken)"/> with a password that never becomes a string.</summary>
    public Task OpenWalletAsync(string filename, CharSecret password, CancellationToken ct = default) =>
        CallWithSecretAsync<RpcAck>("open_wallet", new { filename, password }, ct);

    /// <summary>Writes the open wallet file to --wallet-dir immediately, after any scan step in progress.</summary>
    public Task StoreAsync(CancellationToken ct = default) =>
        CallAsync<JsonElement>("store", null, ct);

    public static decimal AtomicToXmr(ulong atomic) => atomic / (decimal)AtomicUnitsPerXmr;

    /// <summary>The largest accepted amount. It stays below ulong.MaxValue in atomic units (18,446,744.07... XMR), so
    /// the conversion to ulong cannot overflow, and well above the real emission of about 18.4 million, so anything
    /// larger is a typing error.</summary>
    public const decimal MaxXmrAmount = 18_446_744m;

    public static ulong XmrToAtomic(decimal xmr)
    {
        if (xmr < 0m)
        {
            throw new ArgumentOutOfRangeException(nameof(xmr), "An amount cannot be negative.");
        }

        if (xmr > MaxXmrAmount)
        {
            throw new ArgumentOutOfRangeException(nameof(xmr), "The amount is larger than the total Monero supply. Check it for a typing error.");
        }

        return (ulong)decimal.Round(xmr * AtomicUnitsPerXmr, 0);
    }

    public void Dispose()
    {
        _ended.Cancel();
        _http.Dispose();
    }
}

// Result types read from wallet-rpc responses.

public sealed class GetBalanceResult
{
    [JsonPropertyName("balance")] public ulong Balance { get; set; }
    [JsonPropertyName("unlocked_balance")] public ulong UnlockedBalance { get; set; }
    [JsonPropertyName("blocks_to_unlock")] public uint BlocksToUnlock { get; set; }
}

public sealed class GetAddressResult
{
    [JsonPropertyName("address")] public string Address { get; set; } = "";
    [JsonPropertyName("addresses")] public List<AddressInfo> Addresses { get; set; } = new();
}

public sealed class AddressInfo
{
    [JsonPropertyName("address")] public string Address { get; set; } = "";
    [JsonPropertyName("label")] public string Label { get; set; } = "";
    [JsonPropertyName("address_index")] public uint AddressIndex { get; set; }

    /// <summary>Gets whether the address has received a payment.</summary>
    [JsonPropertyName("used")] public bool Used { get; set; }
}

public sealed class CreateAddressResult
{
    [JsonPropertyName("address")] public string Address { get; set; } = "";
    [JsonPropertyName("address_index")] public uint AddressIndex { get; set; }
    [JsonPropertyName("addresses")] public List<string> Addresses { get; set; } = new();
    [JsonPropertyName("address_indices")] public List<uint> AddressIndices { get; set; } = new();
}

public sealed class GetAccountsResult
{
    [JsonPropertyName("total_balance")] public ulong TotalBalance { get; set; }
    [JsonPropertyName("total_unlocked_balance")] public ulong TotalUnlockedBalance { get; set; }
    [JsonPropertyName("subaddress_accounts")] public List<AccountInfo> Accounts { get; set; } = new();
}

public sealed class AccountInfo
{
    [JsonPropertyName("account_index")] public uint AccountIndex { get; set; }
    [JsonPropertyName("base_address")] public string BaseAddress { get; set; } = "";
    [JsonPropertyName("balance")] public ulong Balance { get; set; }
    [JsonPropertyName("unlocked_balance")] public ulong UnlockedBalance { get; set; }
    [JsonPropertyName("label")] public string Label { get; set; } = "";
}

public sealed class CreateAccountResult
{
    [JsonPropertyName("account_index")] public uint AccountIndex { get; set; }
    [JsonPropertyName("address")] public string Address { get; set; } = "";
}

public sealed class SignResult
{
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
}

public sealed class ValidateAddressResult
{
    [JsonPropertyName("valid")] public bool Valid { get; set; }
}

public sealed class VerifyResult
{
    [JsonPropertyName("good")] public bool Good { get; set; }

    /// <summary>Gets which key made the signature, "spend" or "view".</summary>
    [JsonPropertyName("signature_type")] public string SignatureType { get; set; } = "";
}

public sealed class CheckReserveProofResult
{
    [JsonPropertyName("good")] public bool Good { get; set; }
    [JsonPropertyName("total")] public ulong Total { get; set; }
    [JsonPropertyName("spent")] public ulong Spent { get; set; }
}

public sealed class GetTransferByTxidResult
{
    [JsonPropertyName("transfer")] public TransferEntry Transfer { get; set; } = new();
    [JsonPropertyName("transfers")] public List<TransferEntry> Transfers { get; set; } = new();
}

public sealed class GenerateFromKeysResult
{
    [JsonPropertyName("address")] public string Address { get; set; } = "";
    [JsonPropertyName("info")] public string Info { get; set; } = "";
}

public sealed class GetHeightResult
{
    [JsonPropertyName("height")] public ulong Height { get; set; }
}

public sealed class QueryKeyResult
{
    [JsonPropertyName("key")] public string Key { get; set; } = "";
}

/// <summary>Holds the get_tx_key result. Its field is "tx_key", unlike the "key" of query_key, so
/// <see cref="QueryKeyResult"/> cannot be reused here; it would read an empty key.</summary>
public sealed class GetTxKeyResult
{
    [JsonPropertyName("tx_key")] public string TxKey { get; set; } = "";
}

public sealed class GetVersionResult
{
    [JsonPropertyName("version")] public uint Version { get; set; }
}

public sealed class CheckTxKeyResult
{
    [JsonPropertyName("received")] public ulong Received { get; set; }
    [JsonPropertyName("confirmations")] public ulong Confirmations { get; set; }
    [JsonPropertyName("in_pool")] public bool InPool { get; set; }
}

public sealed class TransferResult
{
    [JsonPropertyName("tx_hash")] public string TxHash { get; set; } = "";
    [JsonPropertyName("tx_key")] public string TxKey { get; set; } = "";
    [JsonPropertyName("amount")] public ulong Amount { get; set; }
    [JsonPropertyName("fee")] public ulong Fee { get; set; }

    /// <summary>Gets the signed transaction metadata, present only when get_tx_metadata was requested. It allows a
    /// later broadcast through relay_tx by anyone who holds it, so it stays in memory and is redacted from errors and
    /// logs.</summary>
    [JsonPropertyName("tx_metadata")] public string TxMetadata { get; set; } = "";

    /// <summary>Gets the key images of the coins the transaction spends. Wallet-rpc fills it for do_not_relay
    /// transactions as well.</summary>
    [JsonPropertyName("spent_key_images")] public KeyImageList? SpentKeyImages { get; set; }

    /// <summary>Gets the unsigned set a watch-only wallet answers with, which the copy that holds the spend key signs.
    /// Empty for a wallet that signs by itself.</summary>
    [JsonPropertyName("unsigned_txset")] public string UnsignedTxSet { get; set; } = "";
}

internal sealed class ExportOutputsResult
{
    [JsonPropertyName("outputs_data_hex")] public string Outputs { get; set; } = "";
}

internal sealed class ImportOutputsResult
{
    [JsonPropertyName("num_imported")] public ulong Imported { get; set; }
}

internal sealed class SignedKeyImage
{
    [JsonPropertyName("key_image")] public string KeyImage { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
}

internal sealed class ExportKeyImagesResult
{
    [JsonPropertyName("offset")] public uint Offset { get; set; }
    [JsonPropertyName("signed_key_images")] public List<SignedKeyImage> Images { get; set; } = new();
}

internal sealed class ImportKeyImagesResult
{
    [JsonPropertyName("height")] public ulong Height { get; set; }
    [JsonPropertyName("spent")] public ulong Spent { get; set; }
    [JsonPropertyName("unspent")] public ulong Unspent { get; set; }
}

internal sealed class DescribeTransferResult
{
    [JsonPropertyName("desc")] public List<TransferDescription> Transactions { get; set; } = new();
}

/// <summary>Holds one transaction of a set as describe_transfer decodes it.</summary>
internal sealed class TransferDescription
{
    [JsonPropertyName("amount_in")] public ulong AmountIn { get; set; }
    [JsonPropertyName("amount_out")] public ulong AmountOut { get; set; }
    [JsonPropertyName("recipients")] public List<TransferDestination> Recipients { get; set; } = new();
    [JsonPropertyName("change_amount")] public ulong ChangeAmount { get; set; }
    [JsonPropertyName("change_address")] public string ChangeAddress { get; set; } = "";
    [JsonPropertyName("fee")] public ulong Fee { get; set; }
    [JsonPropertyName("payment_id")] public string PaymentId { get; set; } = "";
    [JsonPropertyName("unlock_time")] public ulong UnlockTime { get; set; }
    [JsonPropertyName("dummy_outputs")] public uint DummyOutputs { get; set; }
    [JsonPropertyName("extra")] public string Extra { get; set; } = "";
    [JsonPropertyName("sources")] public List<TransferSource> Sources { get; set; } = new();
}

internal sealed class TransferSource
{
    [JsonPropertyName("amount")] public ulong Amount { get; set; }
    [JsonPropertyName("global_index")] public ulong GlobalIndex { get; set; }
}

internal sealed class SignTransferResult
{
    [JsonPropertyName("signed_txset")] public string SignedTxSet { get; set; } = "";
    [JsonPropertyName("tx_hash_list")] public List<string> TxHashList { get; set; } = new();
    [JsonPropertyName("tx_key_list")] public List<string> TxKeyList { get; set; } = new();
}

internal sealed class SubmitTransferResult
{
    [JsonPropertyName("tx_hash_list")] public List<string> TxHashList { get; set; } = new();
}

internal sealed class AddressIndexResult
{
    [JsonPropertyName("index")] public SubaddressIndex Index { get; set; } = new();
}

/// <summary>Holds a wallet-rpc key_image_list, {"key_images": ["...", ...]}.</summary>
public sealed class KeyImageList
{
    [JsonPropertyName("key_images")] public List<string>? KeyImages { get; set; }
}

public sealed class RelayTxResult
{
    [JsonPropertyName("tx_hash")] public string TxHash { get; set; } = "";
}

/// <summary>Holds the sweep_all result as parallel lists with one entry per transaction of the sweep. With
/// do_not_relay and get_tx_metadata, each metadata entry is broadcast on its own.</summary>
public sealed class SweepAllResult
{
    [JsonPropertyName("tx_hash_list")] public List<string> TxHashList { get; set; } = new();
    [JsonPropertyName("tx_key_list")] public List<string> TxKeyList { get; set; } = new();
    [JsonPropertyName("amount_list")] public List<ulong> AmountList { get; set; } = new();
    [JsonPropertyName("fee_list")] public List<ulong> FeeList { get; set; } = new();
    [JsonPropertyName("tx_metadata_list")] public List<string> TxMetadataList { get; set; } = new();

    /// <summary>Gets the key images each transaction spends, in the same order as the other lists.</summary>
    [JsonPropertyName("spent_key_images_list")] public List<KeyImageList?>? SpentKeyImagesList { get; set; }
}

public sealed class GetTransfersResult
{
    [JsonPropertyName("in")] public List<TransferEntry> In { get; set; } = new();
    [JsonPropertyName("out")] public List<TransferEntry> Out { get; set; } = new();
    [JsonPropertyName("pending")] public List<TransferEntry> Pending { get; set; } = new();
    [JsonPropertyName("pool")] public List<TransferEntry> Pool { get; set; } = new();

    /// <summary>Gets the sends the node has not had for some minutes, which may still arrive; wallet-rpc lists them only when
    /// "failed" is requested.</summary>
    [JsonPropertyName("failed")] public List<TransferEntry> Failed { get; set; } = new();
}

public sealed class TransferEntry
{
    [JsonPropertyName("txid")] public string TxId { get; set; } = "";
    [JsonPropertyName("amount")] public ulong Amount { get; set; }
    [JsonPropertyName("fee")] public ulong Fee { get; set; }
    [JsonPropertyName("height")] public ulong Height { get; set; }
    [JsonPropertyName("timestamp")] public ulong Timestamp { get; set; }
    [JsonPropertyName("type")] public string Type { get; set; } = "";
    [JsonPropertyName("address")] public string Address { get; set; } = "";

    /// <summary>Gets the receiving subaddress for incoming entries, or the spending account for outgoing ones.</summary>
    [JsonPropertyName("subaddr_index")] public SubaddressIndex SubaddrIndex { get; set; } = new();

    /// <summary>Gets the destinations of an outgoing payment, which only the sending wallet knows.</summary>
    [JsonPropertyName("destinations")] public List<TransferDestination>? Destinations { get; set; }

    [JsonPropertyName("confirmations")] public ulong Confirmations { get; set; }
    [JsonPropertyName("double_spend_seen")] public bool DoubleSpendSeen { get; set; }

    /// <summary>Gets whether wallet-rpc counts the transfer as not yet spendable: the usual confirmations, or a later
    /// unlock time that its sender set.</summary>
    [JsonPropertyName("locked")] public bool Locked { get; set; }

    /// <summary>Gets the unlock time its sender set: a block height below 500,000,000, otherwise a Unix time; 0 for
    /// none.</summary>
    [JsonPropertyName("unlock_time")] public ulong UnlockTime { get; set; }

    /// <summary>Gets the local date and time for display, or an empty string when there is no timestamp or it is out of range.</summary>
    [JsonIgnore]
    public string Date => Timestamp is 0 or > 253_402_300_799UL
        ? ""
        : DateTimeOffset.FromUnixTimeSeconds((long)Timestamp).ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}

/// <summary>Holds the incoming_transfers result, which is {} without a "transfers" field when there are none.</summary>
public sealed class IncomingTransfersResult
{
    [JsonPropertyName("transfers")] public List<OwnedOutput> Transfers { get; set; } = new();
}

/// <summary>Describes one output the wallet owns, called a coin in coin control.</summary>
public sealed class OwnedOutput
{
    [JsonPropertyName("amount")] public ulong Amount { get; set; }
    [JsonPropertyName("spent")] public bool Spent { get; set; }
    [JsonPropertyName("frozen")] public bool Frozen { get; set; }
    [JsonPropertyName("unlocked")] public bool Unlocked { get; set; }
    [JsonPropertyName("key_image")] public string KeyImage { get; set; } = "";
    [JsonPropertyName("tx_hash")] public string TxHash { get; set; } = "";
    [JsonPropertyName("block_height")] public ulong BlockHeight { get; set; }
    [JsonPropertyName("global_index")] public ulong GlobalIndex { get; set; }

    /// <summary>Gets the subaddress that received the output.</summary>
    [JsonPropertyName("subaddr_index")] public SubaddressIndex SubaddrIndex { get; set; } = new();
}

public sealed class SubaddressIndex
{
    [JsonPropertyName("major")] public uint Major { get; set; }
    [JsonPropertyName("minor")] public uint Minor { get; set; }
}

public sealed class TransferDestination
{
    [JsonPropertyName("amount")] public ulong Amount { get; set; }
    [JsonPropertyName("address")] public string Address { get; set; } = "";
}
