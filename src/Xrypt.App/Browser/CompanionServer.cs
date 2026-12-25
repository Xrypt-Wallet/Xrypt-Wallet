using System.IO.Pipes;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Logging;

namespace Xrypt.App.Browser;

/// <summary>
/// Listens on the app's <see cref="CompanionEndpoint"/> for the browser link's native host and for monero:
/// links passed to a second launch. Each connection carries one request, which is parsed and validated again
/// here because the other end can be any program running as the user. A caller has a few seconds to send
/// and the app a few more to answer, so a stalled connection cannot occupy the channel.
/// </summary>
internal sealed class CompanionServer : IAsyncDisposable
{
    private const int MaxConnections = 4;
    private readonly RateLimit _requests = new(20, TimeSpan.FromSeconds(1));

    /// <summary>The time allowed for the request, which is one short line sent right after connecting.</summary>
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(3);

    /// <summary>The time allowed for writing the short reply, so a caller that stops reading cannot hold a slot.</summary>
    private static readonly TimeSpan WriteTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The time the app has to answer; a new address needs a call to the wallet backend.</summary>
    private static readonly TimeSpan AnswerTimeout = TimeSpan.FromSeconds(20);

    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(30);

    private readonly CompanionEndpoint _endpoint;
    private readonly Func<CompanionRequest, Task<byte[]>> _handle;
    private readonly Func<PipeStream, bool> _acceptPeer;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _slots = new(MaxConnections, MaxConnections);
    private readonly object _pipesLock = new();
    private readonly NamedPipeServerStream?[] _windowsPipes = new NamedPipeServerStream?[MaxConnections];
    private Task _loop = Task.CompletedTask;
    private int _disposed;

    /// <param name="handle">Answers one validated request and moves the work to the UI thread itself.</param>
    /// <param name="acceptPeer">Decides whether a connected caller is served (checks pass their own). By default, on Linux
    /// and macOS only a caller running this program's file is served: the native host and a second launch are this
    /// program. On Windows the pipe's access list admits this user's local logons and every caller is served.</param>
    public CompanionServer(CompanionEndpoint endpoint, Func<CompanionRequest, Task<byte[]>> handle, Func<PipeStream, bool>? acceptPeer = null)
    {
        _endpoint = endpoint;
        _handle = handle;
        _acceptPeer = acceptPeer ?? DefaultAcceptPeer;
    }

    private static bool DefaultAcceptPeer(PipeStream pipe) =>
        OperatingSystem.IsWindows() || CompanionEndpoint.PeerRunsProgram(pipe, Environment.ProcessPath);

    /// <summary>Raised once when the channel cannot open because another program holds its name, which may
    /// mean something is trying to answer in Xrypt's place.</summary>
    public event Action? NameTaken;

    public void Start()
    {
        _endpoint.RemoveLeftoverSocket();
        _loop = OperatingSystem.IsWindows()
            ? Task.Run(() => RunWindowsAsync(_cts.Token))
            : Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task RunWindowsAsync(CancellationToken ct)
    {
        for (int i = 0; i < MaxConnections; i++)
        {
            bool first = i == 0;
            try
            {
                NamedPipeServerStream pipe = _endpoint.CreateServer(MaxConnections, first);
                lock (_pipesLock)
                {
                    if (_disposed != 0)
                    {
                        pipe.Dispose();
                        DisposeAllWindowsPipes();
                        return;
                    }

                    _windowsPipes[i] = pipe;
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || (first && ex is IOException))
            {
                DisposeAllWindowsPipes();
                Log.Warn("Another program holds the browser link channel name, so browser requests and monero: links are refused until the next start.");
                NameTaken?.Invoke();
                return;
            }
            catch (OperationCanceledException)
            {
                DisposeAllWindowsPipes();
                return;
            }
            catch (Exception ex)
            {
                // A secondary slot failed to open for a passing reason. Its worker retries with backoff, and the open slots stay held.
                Log.WarnOnce("browser-link-listen-" + ex.GetType().Name, "The browser link channel paused listening briefly: " + ex.GetType().Name);
            }
        }

        Task[] workers = new Task[MaxConnections];
        for (int i = 0; i < MaxConnections; i++)
        {
            int slot = i;
            workers[i] = RunWindowsSlotAsync(slot, ct);
        }

        await Task.WhenAll(workers).ConfigureAwait(false);
    }

    private async Task RunWindowsSlotAsync(int index, CancellationToken ct)
    {
        int failures = 0;
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe;
            lock (_pipesLock)
            {
                pipe = _windowsPipes[index];
            }

            if (pipe is null)
            {
                try
                {
                    pipe = _endpoint.CreateServer(MaxConnections, first: false);
                    lock (_pipesLock)
                    {
                        if (_disposed != 0 || ct.IsCancellationRequested)
                        {
                            pipe.Dispose();
                            return;
                        }

                        _windowsPipes[index] = pipe;
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception ex)
                {
                    Log.WarnOnce("browser-link-listen-" + ex.GetType().Name, "The browser link channel paused listening briefly: " + ex.GetType().Name);
                    failures++;
                    if (!await BackoffAsync(failures, ct).ConfigureAwait(false))
                    {
                        return;
                    }

                    continue;
                }
            }

            try
            {
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                failures = 0;
                await ServeConnectedAsync(pipe, ct).ConfigureAwait(false);
                if (pipe.IsConnected)
                {
                    pipe.Disconnect();
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log.WarnOnce("browser-link-listen-" + ex.GetType().Name, "The browser link channel paused listening briefly: " + ex.GetType().Name);
                failures++;

                NamedPipeServerStream? broken;
                lock (_pipesLock)
                {
                    broken = _windowsPipes[index];
                    _windowsPipes[index] = null;
                }

                try { broken?.Dispose(); } catch (Exception d) when (d is IOException or ObjectDisposedException) { }

                if (!await BackoffAsync(failures, ct).ConfigureAwait(false))
                {
                    break;
                }
            }
        }

        NamedPipeServerStream? leftover;
        lock (_pipesLock)
        {
            leftover = _windowsPipes[index];
            _windowsPipes[index] = null;
        }

        try { leftover?.Dispose(); } catch (Exception d) when (d is IOException or ObjectDisposedException) { }
    }

    private void DisposeAllWindowsPipes()
    {
        lock (_pipesLock)
        {
            for (int i = 0; i < _windowsPipes.Length; i++)
            {
                NamedPipeServerStream? p = _windowsPipes[i];
                _windowsPipes[i] = null;
                try { p?.Dispose(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
            }
        }
    }

    private static async Task<bool> BackoffAsync(int failures, CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(failures, MaxBackoff.TotalSeconds)), ct).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>
    /// Serves the Unix socket. All instances share one listening socket, which .NET closes and unlinks when the
    /// last instance is disposed. With every slot busy no instance waits, so when the busy connections ended
    /// together the socket would be closed and created again, resetting every client still queued on it (a
    /// browser request, or a second launch handing over a link). One extra instance that never accepts is
    /// therefore held for the life of the loop, which keeps the socket open.
    /// </summary>
    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        bool first = true;
        int failures = 0;
        NamedPipeServerStream? keeper = null;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await _slots.WaitAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                // The slot stays taken until the connection is served or until GiveBack releases it.
                NamedPipeServerStream? pipe = null;
                try
                {
                    keeper ??= _endpoint.CreateServer(MaxConnections + 1, first);
                    pipe = _endpoint.CreateServer(MaxConnections + 1, first);
                    first = false;
                    await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    failures = 0;
                    NamedPipeServerStream connected = pipe;
                    pipe = null;
                    _ = Task.Run(() => ServeAsync(connected, ct), CancellationToken.None);
                }
                catch (OperationCanceledException)
                {
                    GiveBack(pipe);
                    return;
                }
                catch (UnauthorizedAccessException) when (first)
                {
                    GiveBack(pipe);
                    Log.Warn("Another program holds the browser link channel name, so browser requests and monero: links are refused until the next start.");
                    NameTaken?.Invoke();
                    return;
                }
                catch (Exception ex)
                {
                    // For any other failure the channel keeps retrying, more slowly, instead of going silent until restart.
                    GiveBack(pipe);
                    Log.WarnOnce("browser-link-listen-" + ex.GetType().Name, "The browser link channel paused listening briefly: " + ex.GetType().Name);
                    failures++;
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(Math.Min(failures, MaxBackoff.TotalSeconds)), ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
            }
        }
        finally
        {
            try { keeper?.Dispose(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
        }
    }

    /// <summary>Closes a pipe that never served a connection and releases its slot.</summary>
    private void GiveBack(NamedPipeServerStream? pipe)
    {
        try
        {
            pipe?.Dispose();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
        }

        _slots.Release();
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            await ServeConnectedAsync(pipe, ct).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }

            _slots.Release();
        }
    }

    private async Task ServeConnectedAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            if (!_acceptPeer(pipe))
            {
                Log.WarnOnce("browser-link-foreign-peer", "A program other than Xrypt connected to the browser link channel and was not answered.");
                return; // nothing is read from it and nothing is written
            }

            byte[]? line;
            using (var read = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                read.CancelAfter(ReadTimeout);
                line = await CompanionWire.ReadLineAsync(pipe, CompanionProtocol.MaxLocalRequestBytes, read.Token).ConfigureAwait(false);
            }

            if (line is null)
            {
                return;
            }

            bool accepted;
            lock (_requests)
            {
                accepted = _requests.TryTake();
            }

            if (!accepted)
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(WriteTimeout);
                byte[] refusal = CompanionProtocol.Fail(CompanionProtocol.TryReadId(line),
                    new CompanionError(CompanionErrors.TooMany, "Too many requests. Try again shortly."));
                await CompanionWire.WriteLineAsync(pipe, refusal, limit.Token).ConfigureAwait(false);
                return;
            }

            CompanionRequest? request = CompanionProtocol.Parse(line, via: null, out CompanionError? error);
            byte[] reply = request is null
                ? CompanionProtocol.Fail(CompanionProtocol.TryReadId(line), error!)
                : await AnswerAsync(request, ct).ConfigureAwait(false);
            using var write = CancellationTokenSource.CreateLinkedTokenSource(ct);
            write.CancelAfter(WriteTimeout);
            await CompanionWire.WriteLineAsync(pipe, reply, write.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or ObjectDisposedException)
        {
            // The caller left, sent too much or was too slow, so there is no one to answer.
        }
        catch (Exception ex)
        {
            Log.ErrorOnce("browser-link-serve", "A browser link request failed", ex);
        }
    }

    /// <summary>Returns the app's answer, or a refusal when it is late. The work may still finish afterwards; a
    /// new address then exists in the wallet and the app reports it on screen.</summary>
    private async Task<byte[]> AnswerAsync(CompanionRequest request, CancellationToken ct)
    {
        Task<byte[]> work = _handle(request);
        try
        {
            return await work.WaitAsync(AnswerTimeout, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            // No one awaits the work now, so a later failure is logged instead of going unobserved.
            _ = work.ContinueWith(static t => Log.ErrorOnce("browser-link-late", "A browser link request failed after its answer was given up", t.Exception!),
                CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (ex is OperationCanceledException)
            {
                throw;
            }

            return CompanionProtocol.Fail(request.Id, new CompanionError(CompanionErrors.Failed, "Xrypt did not answer in time. Try again shortly."));
        }
    }

    /// <summary>Stops listening. Repeated calls are safe and the method does not throw, because the app
    /// shutdown that follows (which shreds the wallet's temporary files) must run regardless.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            await _loop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log.Warn("The browser link channel did not close cleanly: " + ex.GetType().Name);
        }
        finally
        {
            DisposeAllWindowsPipes();
        }

        // The token source is not disposed, since a connection still being served may hold its token.
    }
}
