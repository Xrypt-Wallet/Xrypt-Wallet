namespace Xrypt.Engine.Browser;

/// <summary>
/// Runs Xrypt as the native messaging host that a browser starts for the browser link extension. The host
/// reads messages from standard input, validates each, forwards it to the running app over the local
/// channel, and writes back the reply rebuilt from the fields that request type answers with. It holds no
/// wallet and opens nothing, because every decision belongs to the app. A payment request or "show" starts
/// the app first when it is not running.
/// </summary>
public sealed class NativeHost
{
    private readonly CompanionCaller _caller;
    private readonly Func<byte[], CancellationToken, Task<byte[]?>> _forward;
    private readonly Func<bool> _launchApp;
    private readonly Func<bool> _appRunning;
    private readonly TimeSpan _startWait;

    /// <param name="caller">The browser that started this host (see <see cref="TryIdentifyCaller"/>).</param>
    /// <param name="forward">Sends a request line to the app and returns null when no app is listening.</param>
    /// <param name="launchApp">Starts the app and returns false when the start fails.</param>
    /// <param name="startWait">How long a newly started app has to begin listening.</param>
    /// <param name="appRunning">Whether a copy of the app is running, possibly still starting or busy. Such a
    /// copy is waited for and not started a second time.</param>
    public NativeHost(CompanionCaller caller, Func<byte[], CancellationToken, Task<byte[]?>> forward, Func<bool> launchApp, TimeSpan? startWait = null, Func<bool>? appRunning = null)
    {
        _caller = caller;
        _forward = forward ?? throw new ArgumentNullException(nameof(forward));
        _launchApp = launchApp ?? throw new ArgumentNullException(nameof(launchApp));
        _appRunning = appRunning ?? (() => false);
        _startWait = startWait ?? TimeSpan.FromSeconds(25);
    }

    /// <summary>
    /// Identifies the allowed extension behind a native messaging host launch, and reports whether the
    /// arguments look like such a launch at all. Chrome passes the caller origin ("chrome-extension://&lt;id&gt;/",
    /// followed on Windows by "--parent-window=&lt;handle&gt;"); Firefox passes the host manifest path and the
    /// extension id. Any other command line returns null, including a browser launch for a foreign extension.
    /// The browser already checks the manifest list, and this is a second check.
    /// </summary>
    public static CompanionCaller? TryIdentifyCaller(IReadOnlyList<string> args, out bool looksLikeHostLaunch)
    {
        ArgumentNullException.ThrowIfNull(args);
        looksLikeHostLaunch = false;
        if (args.Count is >= 1 and <= 2 && args[0].StartsWith("chrome-extension://", StringComparison.Ordinal))
        {
            looksLikeHostLaunch = true;
            if (args.Count == 2 && !args[1].StartsWith("--parent-window=", StringComparison.Ordinal))
            {
                return null;
            }

            string origin = args[0];
            return BrowserRegistration.ChromeExtensionIds.Any(id => string.Equals(origin, "chrome-extension://" + id + "/", StringComparison.Ordinal))
                ? CompanionCaller.Chrome
                : null;
        }

        if (args.Count == 2 && args[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase) && args[1].Contains('@', StringComparison.Ordinal))
        {
            looksLikeHostLaunch = true;
            return BrowserRegistration.FirefoxExtensionIds.Contains(args[1], StringComparer.Ordinal) ? CompanionCaller.Firefox : null;
        }

        return null;
    }

    /// <summary>Serves messages until the browser closes standard input or stops reading replies, and returns
    /// the process exit code.</summary>
    public async Task<int> RunAsync(Stream input, Stream output, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                byte[]? message;
                try
                {
                    message = await NativeMessaging.ReadAsync(input, ct).ConfigureAwait(false);
                }
                catch (InvalidDataException)
                {
                    // The framing cannot be recovered, so the host answers once and stops.
                    await NativeMessaging.WriteAsync(output, CompanionProtocol.Fail(string.Empty, new CompanionError(CompanionErrors.TooLarge, "The message exceeds the size limit or ends too early.")), ct).ConfigureAwait(false);
                    return 1;
                }

                if (message is null)
                {
                    return 0;
                }

                byte[] reply = await HandleAsync(message, ct).ConfigureAwait(false);
                await NativeMessaging.WriteAsync(output, reply, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            return 1; // the browser closed the popup and its pipes before the answer, so no one is left to answer
        }

        return 0;
    }

    /// <summary>Turns one browser message into its reply. The method does not throw; any failure becomes a
    /// refusal with a fixed sentence, so no exception text reaches the browser.</summary>
    public async Task<byte[]> HandleAsync(byte[] message, CancellationToken ct = default)
    {
        CompanionRequest? request = CompanionProtocol.Parse(message, _caller, out CompanionError? error);
        if (request is null)
        {
            return CompanionProtocol.Fail(CompanionProtocol.TryReadId(message), error!);
        }

        byte[] line = CompanionProtocol.Serialize(request);
        try
        {
            byte[]? reply = await _forward(line, ct).ConfigureAwait(false);
            bool running = reply is null && _appRunning();
            if (reply is null && request.Type is CompanionRequestType.Pay or CompanionRequestType.Show)
            {
                reply = await StartAppAndForwardAsync(line, launch: !running, ct).ConfigureAwait(false);
            }

            if (reply is null)
            {
                return CompanionProtocol.Fail(request.Id, running || _appRunning()
                    ? new CompanionError(CompanionErrors.NotReady, "Xrypt is busy or still starting. Try again shortly.")
                    : new CompanionError(CompanionErrors.NotRunning, "Xrypt is not running."));
            }

            return CompanionProtocol.RebuildReply(reply, request)
                   ?? CompanionProtocol.Fail(request.Id, new CompanionError(CompanionErrors.Failed, "Xrypt sent a reply the Browser link cannot read."));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return CompanionProtocol.Fail(request.Id, new CompanionError(CompanionErrors.Failed, "Xrypt did not answer. Try again, and restart Xrypt if the problem continues."));
        }
    }

    /// <summary>Starts the app unless a copy is already running, then forwards the request once the app listens.</summary>
    private async Task<byte[]?> StartAppAndForwardAsync(byte[] line, bool launch, CancellationToken ct)
    {
        if (launch && !_launchApp())
        {
            return null;
        }

        long until = Environment.TickCount64 + (long)_startWait.TotalMilliseconds;
        while (Environment.TickCount64 < until)
        {
            await Task.Delay(250, ct).ConfigureAwait(false);
            if (await _forward(line, ct).ConfigureAwait(false) is { } reply)
            {
                return reply;
            }
        }

        return null;
    }
}
