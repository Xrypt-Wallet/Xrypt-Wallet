using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Logging;

namespace Xrypt.App.Browser;

/// <summary>
/// Holds the Browser link channel in a process of its own while Enhanced Security closes this one to other programs
/// (Linux). A caller sends only to a listener that runs from its own program file, which it reads from
/// <c>/proc/&lt;pid&gt;/exe</c>, and the kernel shows that link of a closed process to root alone. The relay is the same
/// program file, started by this process and left open, so the callers check it as they always checked the program. It
/// runs the same <see cref="CompanionServer"/> with the same check of its callers, passes each request on and gets the
/// answer back. It holds no wallet and no vault.
/// <para>
/// The two talk over a socket pair and not over the relay's standard streams. Those are pipes, and any program of the
/// user may open a pipe of an open process again under <c>/proc/&lt;pid&gt;/fd</c>, and could so write requests of its own
/// past the check of the callers. The kernel does not open a socket that way.
/// </para>
/// <para>
/// The relay serves only a parent that runs from its own file, so another program cannot start one to stand behind the
/// real program's name. It has to read that before the parent closes itself, so <see cref="StartAsync"/> comes first, and a
/// relay that ended cannot be replaced until the program restarts.
/// </para>
/// </summary>
internal sealed class CompanionRelay : IAsyncDisposable
{
    /// <summary>The argument that starts the program as a relay.</summary>
    internal const string Argument = "--browser-link-relay";

    private const string Ready = "ready";
    private const string Taken = "taken";

    /// <summary>The longest line between the two processes: a request or an answer behind its number.</summary>
    private const int MaxLineBytes = CompanionProtocol.MaxLocalRequestBytes + 32;

    private readonly Process _process;
    private readonly NetworkStream _channel;
    private readonly SemaphoreSlim _writing = new(1, 1);
    private int _disposed;

    private CompanionRelay(Process process, NetworkStream channel) => (_process, _channel) = (process, channel);

    /// <summary>Gets the process id of the relay.</summary>
    internal int ProcessId => _process.Id;

    /// <summary>Raised when another program holds the name of the channel (see <see cref="CompanionServer.NameTaken"/>).</summary>
    public event Action? NameTaken;

    /// <summary>Raised when the relay ended although the program still runs.</summary>
    public event Action? Stopped;

    /// <summary>Starts the relay and waits until it has checked this process and listens. Returns null when it does not
    /// within <paramref name="limit"/>.</summary>
    /// <param name="program">This program's file.</param>
    /// <param name="arguments">The arguments that start it as a relay. The number of the socket it inherits is added.</param>
    public static async Task<CompanionRelay?> StartAsync(string program, IEnumerable<string> arguments, TimeSpan limit)
    {
        Process? process = null;
        NetworkStream? channel = null;
        try
        {
            int[] pair = new int[2];
            if (socketpair(AfUnix, SockStream | SockCloseOnExec, 0, pair) != 0)
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
            }

            channel = Open(pair[0]);
            using (var theirs = new SafeSocketHandle(pair[1], ownsHandle: true)) // closed here once the relay has it
            {
                if (fcntl(pair[1], SetDescriptorFlags, 0) != 0) // the relay inherits this end and no other
                {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
                }

                process = Process.Start(new ProcessStartInfo(program, [.. arguments, pair[1].ToString(CultureInfo.InvariantCulture)]) { UseShellExecute = false });
            }

            byte[]? first = await CompanionWire.ReadLineAsync(channel, MaxLineBytes).WaitAsync(limit).ConfigureAwait(false);
            if (process is not null && first is not null && Encoding.UTF8.GetString(first) == Ready)
            {
                return new CompanionRelay(process, channel);
            }

            Log.Warn("The browser link relay ended at once.");
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or TimeoutException or System.ComponentModel.Win32Exception)
        {
            Log.Warn("The browser link relay did not start: " + ex.GetType().Name);
        }

        channel?.Dispose();
        End(process);
        return null;
    }

    /// <summary>Answers the requests the relay passes on, from now on. Those that came earlier are waiting.</summary>
    public void Serve(Func<CompanionRequest, Task<byte[]>> handle) => _ = Task.Run(() => ServeAsync(handle));

    private async Task ServeAsync(Func<CompanionRequest, Task<byte[]>> handle)
    {
        try
        {
            while (await CompanionWire.ReadLineAsync(_channel, MaxLineBytes).ConfigureAwait(false) is { } line)
            {
                if (Encoding.UTF8.GetString(line) == Taken)
                {
                    NameTaken?.Invoke();
                }
                else if (Numbered.TryRead(line, out int number, out ReadOnlyMemory<byte> json))
                {
                    _ = AnswerAsync(number, json, handle);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ObjectDisposedException or InvalidOperationException)
        {
            // the relay is gone or no longer makes sense, which is the same to the user
        }

        if (_disposed == 0)
        {
            Log.Warn("The browser link relay ended, so browser requests and monero: links are refused until the next start.");
            End(_process);
            Stopped?.Invoke();
        }
    }

    private async Task AnswerAsync(int number, ReadOnlyMemory<byte> json, Func<CompanionRequest, Task<byte[]>> handle)
    {
        byte[] reply;
        try
        {
            // Checked again here, as the program checks everything that comes in over the channel.
            reply = CompanionProtocol.Parse(json.Span, via: null, out CompanionError? error) is { } request
                ? await handle(request).ConfigureAwait(false)
                : CompanionProtocol.Fail(CompanionProtocol.TryReadId(json.Span), error!);
        }
        catch (Exception ex)
        {
            Log.ErrorOnce("browser-link-serve", "A browser link request failed", ex);
            reply = CompanionProtocol.Fail(CompanionProtocol.TryReadId(json.Span), new CompanionError(CompanionErrors.Failed, "Xrypt could not answer. Try again shortly."));
        }

        try
        {
            await Numbered.WriteAsync(_channel, number, reply, _writing).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // the relay is gone; ServeAsync reports it
        }
    }

    /// <summary>Ends the relay, which closes the channel and removes its socket. Does not throw, like
    /// <see cref="CompanionServer.DisposeAsync"/>.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _channel.Dispose();
            using var late = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            await _process.WaitForExitAsync(late.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or OperationCanceledException)
        {
            Log.Warn("The browser link relay did not close cleanly: " + ex.GetType().Name);
        }
        finally
        {
            End(_process);
        }
    }

    private static void End(Process? process)
    {
        try
        {
            process?.Kill();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // it has ended
        }
    }

    // ------------------------------------------------------------------ the relay process

    /// <summary>Runs this process as the relay on the inherited socket <paramref name="socket"/> until that ends, which it
    /// does when the program closes it or ends in any way. Returns the exit code: 3 when the program that started it does
    /// not run from <paramref name="program"/>, this process's own file, and 4 when there is no such socket.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    internal static async Task<int> RunAsync(CompanionEndpoint endpoint, string? program, string socket)
    {
        if (!CompanionEndpoint.ParentRunsProgram(program))
        {
            return 3;
        }

        if (!int.TryParse(socket, NumberStyles.None, CultureInfo.InvariantCulture, out int descriptor) || descriptor <= 2)
        {
            return 4;
        }

        NetworkStream channel;
        try
        {
            channel = Open(descriptor);
        }
        catch (Exception ex) when (ex is SocketException or IOException or ArgumentException)
        {
            return 4;
        }

        await using NetworkStream closed = channel;
        using var writing = new SemaphoreSlim(1, 1);
        var waiting = new ConcurrentDictionary<int, TaskCompletionSource<byte[]>>();
        int last = 0;
        async Task<byte[]> PassOnAsync(CompanionRequest request)
        {
            int number = Interlocked.Increment(ref last);
            var answer = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            waiting[number] = answer;
            await Numbered.WriteAsync(channel, number, CompanionProtocol.Serialize(request), writing).ConfigureAwait(false);
            return await answer.Task.ConfigureAwait(false); // the server gives up on a late answer itself
        }

        await using var server = new CompanionServer(endpoint, PassOnAsync);
        await CompanionWire.WriteLineAsync(channel, Encoding.UTF8.GetBytes(Ready)).ConfigureAwait(false);
        server.NameTaken += () => _ = Numbered.WriteLineAsync(channel, Encoding.UTF8.GetBytes(Taken), writing);
        server.Start();

        try
        {
            while (await CompanionWire.ReadLineAsync(channel, MaxLineBytes).ConfigureAwait(false) is { } line)
            {
                if (Numbered.TryRead(line, out int number, out ReadOnlyMemory<byte> reply) && waiting.TryRemove(number, out TaskCompletionSource<byte[]>? answer))
                {
                    answer.SetResult(reply.ToArray());
                }
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            // the program is gone
        }

        return 0;
    }

    private const int AfUnix = 1;
    private const int SockStream = 1;
    private const int SockCloseOnExec = 0x80000;
    private const int SetDescriptorFlags = 2; // F_SETFD

    private static NetworkStream Open(int descriptor) =>
        new(new Socket(new SafeSocketHandle(descriptor, ownsHandle: true)), ownsSocket: true);

    [DllImport("libc", SetLastError = true)]
    private static extern int socketpair(int domain, int type, int protocol, [Out] int[] pair);

    [DllImport("libc", SetLastError = true)]
    private static extern int fcntl(int descriptor, int command, int argument);

    /// <summary>One message between the two processes: a number, a space, the JSON and a newline.</summary>
    private static class Numbered
    {
        public static bool TryRead(byte[] line, out int number, out ReadOnlyMemory<byte> json)
        {
            int space = Array.IndexOf(line, (byte)' ');
            json = space > 0 ? line.AsMemory(space + 1) : default;
            number = 0;
            return space > 0 && int.TryParse(Encoding.UTF8.GetString(line, 0, space), NumberStyles.None, CultureInfo.InvariantCulture, out number);
        }

        public static Task WriteAsync(Stream output, int number, byte[] json, SemaphoreSlim writing) =>
            WriteLineAsync(output, [.. Encoding.UTF8.GetBytes(number.ToString(CultureInfo.InvariantCulture)), (byte)' ', .. json], writing);

        public static async Task WriteLineAsync(Stream output, byte[] line, SemaphoreSlim writing)
        {
            await writing.WaitAsync().ConfigureAwait(false);
            try
            {
                await CompanionWire.WriteLineAsync(output, line).ConfigureAwait(false);
            }
            finally
            {
                writing.Release();
            }
        }
    }
}
