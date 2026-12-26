using System.Diagnostics;
using System.IO.Pipes;
using Tmds.DBus.Protocol;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>The Linux lock watch against a real bus: a private <c>dbus-daemon</c> started for the test, with a small fake
/// logind and screen saver service on it. Each of logind's <c>Lock</c>, a screen saver's <c>ActiveChanged(true)</c> and
/// logind's <c>PrepareForSleep(true)</c> must lock, the delay lock must be taken at start, held while the work runs and
/// released after it, and taken again on <c>PrepareForSleep(false)</c>. The test does not touch the user's own buses.</summary>
public sealed class LinuxDBusIntegrationTests
{
    private const string Logind = "org.freedesktop.login1";
    private const string LogindPath = "/org/freedesktop/login1";
    private const string Manager = "org.freedesktop.login1.Manager";
    private const string SessionInterface = "org.freedesktop.login1.Session";
    private const string SessionPath = "/org/freedesktop/login1/session/_42";

    [LinuxDBusFact]
    public async Task LockActiveChangedAndPrepareForSleepEachLockTheWallet()
    {
        using var daemon = PrivateBus.Start();
        await using var logind = await FakeLogind.StartAsync(daemon.Address);
        int locks = 0, sleeps = 0;
        bool delayHeldWhenWorkEnded = true;
        var workRunning = new ManualResetEventSlim();
        var workMayEnd = new ManualResetEventSlim(); // the test says when, so no look at the lock comes too late on a busy computer

        using var monitor = new LinuxLockMonitor(
            new DBusLockBus(daemon.Address, daemon.Address),
            work => Task.Run(work),
            () => Interlocked.Increment(ref locks),
            () =>
            {
                Interlocked.Increment(ref sleeps);
                workRunning.Set();
                workMayEnd.Wait(TimeSpan.FromMinutes(1)); // the urgent work: backends stopped, key zeroed
                delayHeldWhenWorkEnded = !logind.LastInhibitReleased;
            },
            TimeSpan.FromMinutes(2)); // the watch lets logind go on after this, finished or not, so it is longer than the work may take here
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.True(status.Session && status.Sleep && status.Delay, "Problem: " + status.Problem);
        Assert.Null(status.Problem);

        // The delay lock is taken at start, with the arguments the spec names.
        Assert.True(await Wait.UntilAsync(() => logind.Inhibits.Count == 1), "no Inhibit call");
        Assert.Equal(["sleep", "Xrypt", "Lock the wallet before sleep", "delay"], logind.Inhibits[0]);
        Assert.False(logind.LastInhibitReleased);

        // logind's Lock signal, for this session only. The bus keeps the order of one sender, so whatever a signal that must not
        // lock did is counted by the time the ones after it have been, and the count at the end is exact.
        logind.Emit("/org/freedesktop/login1/session/_999", SessionInterface, "Lock"); // another session's Lock
        logind.Emit(SessionPath, SessionInterface, "Lock");
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 1), "Lock did not lock, or that of another session did");

        // A screen saver that goes inactive does not lock; going active locks, for each of the interfaces and paths in use.
        logind.EmitBool("/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver", "ActiveChanged", false);
        logind.EmitBool("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver", "ActiveChanged", false);
        logind.EmitBool("/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver", "ActiveChanged", true);
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 2), "org.freedesktop.ScreenSaver did not lock");
        logind.EmitBool("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver", "ActiveChanged", true);
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 3), "org.gnome.ScreenSaver did not lock");
        logind.EmitBool("/ScreenSaver", "org.freedesktop.ScreenSaver", "ActiveChanged", true); // KDE's older path
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 4), "the /ScreenSaver path did not lock");

        // Sleep: logind is held back for as long as the work runs, and the lock is released after it.
        logind.EmitBool(LogindPath, Manager, "PrepareForSleep", true);
        Assert.True(await Wait.UntilAsync(() => workRunning.IsSet), "PrepareForSleep(true) did not start the work");
        await Task.Delay(300); // so that a release that came too early is seen
        Assert.False(logind.LastInhibitReleased, "the delay lock was released before the work finished");
        workMayEnd.Set();
        Assert.True(await Wait.UntilAsync(() => logind.LastInhibitReleased), "the delay lock was never released");
        Assert.True(delayHeldWhenWorkEnded);
        Assert.Equal(1, Volatile.Read(ref sleeps));
        Assert.Equal(4, Volatile.Read(ref locks));

        // Wake: the lock is taken again.
        logind.EmitBool(LogindPath, Manager, "PrepareForSleep", false);
        Assert.True(await Wait.UntilAsync(() => logind.Inhibits.Count == 2), "no second Inhibit call after waking");
        Assert.False(logind.LastInhibitReleased);

        monitor.Dispose();
        Assert.True(await Wait.UntilAsync(() => logind.LastInhibitReleased), "disposing the watch did not release the delay lock");
    }

    [LinuxDBusFact]
    public async Task NoBusAtTheAddressIsReportedNotThrown()
    {
        string nowhere = "unix:path=" + Path.Combine(Path.GetTempPath(), "xrypt-no-such-bus-" + Guid.NewGuid().ToString("N"));
        using var monitor = new LinuxLockMonitor(new DBusLockBus(nowhere, nowhere), work => Task.Run(work), () => { }, () => { }, TimeSpan.FromSeconds(1));

        LinuxLockStatus status = await monitor.StartAsync();

        Assert.False(status.Session || status.Sleep || status.Delay);
        Assert.Contains("idle lock still works", status.Problem, StringComparison.Ordinal);
    }

    [LinuxDBusFact]
    public async Task ABusWithoutLogindReportsSleepAndKeepsTheScreenSaverWatch()
    {
        using var daemon = PrivateBus.Start();
        int locks = 0;
        using var monitor = new LinuxLockMonitor(new DBusLockBus(daemon.Address, daemon.Address), work => Task.Run(work), () => Interlocked.Increment(ref locks), () => { }, TimeSpan.FromSeconds(1));

        LinuxLockStatus status = await monitor.StartAsync();

        Assert.True(status.Session, "the screen saver watch should work without logind");
        Assert.False(status.Delay);
        Assert.NotNull(status.Problem);

        // Nobody owns logind's name here, and a screen saver service of this bus is enough to lock.
        await using var saver = await FakeLogind.StartAsync(daemon.Address, ownLogind: false);
        saver.EmitBool("/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver", "ActiveChanged", true);
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 1), "the screen saver did not lock");
    }

    /// <summary>A desktop leaves one of the two screen saver names free, and any program of the session may take it. What such a
    /// program sends instead of one boolean is no signal, and takes nothing away from the watch.</summary>
    [LinuxDBusFact]
    public async Task ASignalWithAnotherBodyIsIgnoredAndEndsNothing()
    {
        using var daemon = PrivateBus.Start();
        await using var desktop = await FakeLogind.StartAsync(daemon.Address, savers: ["org.freedesktop.ScreenSaver"]);
        await using var other = await FakeLogind.StartAsync(daemon.Address, ownLogind: false, savers: ["org.gnome.ScreenSaver"]);
        int locks = 0, sleeps = 0;
        var changes = new System.Collections.Concurrent.ConcurrentQueue<LinuxLockStatus>();
        using var monitor = new LinuxLockMonitor(new DBusLockBus(daemon.Address, daemon.Address), work => Task.Run(work),
            () => Interlocked.Increment(ref locks), () => Interlocked.Increment(ref sleeps), TimeSpan.FromSeconds(4));
        Assert.Null((await monitor.StartAsync()).Problem);
        monitor.Follow((status, _) => changes.Enqueue(status));

        other.Emit("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver", "ActiveChanged"); // no body
        other.EmitText("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver", "ActiveChanged", "true");
        desktop.Emit(LogindPath, Manager, "PrepareForSleep");
        desktop.EmitText(LogindPath, Manager, "PrepareForSleep", "true");

        // The bus keeps the order of one sender, so these come after the others, over the same connections.
        other.EmitBool("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver", "ActiveChanged", true);
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 1), "the session bus watch ended");
        desktop.EmitBool("/ScreenSaver", "org.freedesktop.ScreenSaver", "ActiveChanged", true);
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 2), "the watch of the other screen saver ended");
        desktop.EmitBool(LogindPath, Manager, "PrepareForSleep", true);
        Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref sleeps) == 1), "the system bus watch ended");
        Assert.Empty(changes); // and no connection had to be made again
    }

    /// <summary>The bus ends and starts again on the same address, as an update of it does.</summary>
    [LinuxDBusFact]
    public async Task ABusThatRestartsIsWatchedAgain()
    {
        string address = "unix:path=" + Path.Combine(Path.GetTempPath(), "xrypt-bus-" + Guid.NewGuid().ToString("N"));
        int locks = 0, sleeps = 0;
        var changes = new System.Collections.Concurrent.ConcurrentQueue<LinuxLockStatus>();
        LinuxLockMonitor? monitor = null;
        try
        {
            using (var first = PrivateBus.Start(address))
            {
                await using var logind = await FakeLogind.StartAsync(address);
                monitor = new LinuxLockMonitor(new DBusLockBus(address, address), work => Task.Run(work), () => Interlocked.Increment(ref locks),
                    () => Interlocked.Increment(ref sleeps), TimeSpan.FromSeconds(4)) { Pauses = [TimeSpan.Zero, TimeSpan.FromMilliseconds(50)] };
                Assert.Null((await monitor.StartAsync()).Problem);
                monitor.Follow((status, _) => changes.Enqueue(status));
            }

            Assert.True(await Wait.UntilAsync(() => changes.LastOrDefault() is { SystemLost: true, SessionLost: true }), "the end of the bus was not noticed");
            using var second = PrivateBus.Start(address);
            await using var again = await FakeLogind.StartAsync(address);
            Assert.True(await Wait.UntilAsync(() => changes.Last().Problem is null, seconds: 30), "it did not connect to the new bus");
            Assert.True(changes.Last() is { Session: true, Sleep: true, Delay: true });
            Assert.False(again.LastInhibitReleased);

            again.Emit(SessionPath, SessionInterface, "Lock");
            Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 1), "Lock did not lock");
            again.EmitBool("/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver", "ActiveChanged", true);
            Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref locks) == 2), "the screen saver did not lock");
            again.EmitBool(LogindPath, Manager, "PrepareForSleep", true);
            Assert.True(await Wait.UntilAsync(() => Volatile.Read(ref sleeps) == 1), "PrepareForSleep did not start the work");
        }
        finally
        {
            monitor?.Dispose();
            File.Delete(address["unix:path=".Length..]);
        }
    }

    /// <summary>A private message bus: <c>dbus-daemon --session</c> on a socket of its own, ended when this is disposed.</summary>
    private sealed class PrivateBus : IDisposable
    {
        private readonly Process _process;

        private PrivateBus(Process process, string address)
        {
            _process = process;
            Address = address;
        }

        public string Address { get; }

        /// <summary>Starts a bus on a socket of its own choice, or on <paramref name="at"/>.</summary>
        public static PrivateBus Start(string? at = null)
        {
            string daemon = LinuxDBusFactAttribute.FindDaemon()
                            ?? throw new InvalidOperationException("dbus-daemon is not installed, and XRYPT_REQUIRE_DBUS is set (sudo apt-get install dbus-daemon).");
            if (at is not null)
            {
                File.Delete(at["unix:path=".Length..]); // what a bus that was killed left behind
            }

            var info = new ProcessStartInfo(daemon, ["--session", "--nofork", "--print-address=1", .. at is null ? (string[])[] : ["--address=" + at]])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            info.Environment.Remove("DBUS_SESSION_BUS_ADDRESS"); // never the user's own bus
            Process process = Process.Start(info) ?? throw new InvalidOperationException("dbus-daemon did not start.");
            Task<string?> line = process.StandardOutput.ReadLineAsync();
            if (!line.Wait(TimeSpan.FromSeconds(20)) || string.IsNullOrWhiteSpace(line.Result))
            {
                process.Kill();
                throw new InvalidOperationException("dbus-daemon printed no address: " + process.StandardError.ReadToEnd());
            }

            return new PrivateBus(process, line.Result.Trim());
        }

        public void Dispose()
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill();
                    _process.WaitForExit(5000);
                }
            }
            catch (InvalidOperationException)
            {
                // Already gone.
            }

            _process.Dispose();
        }
    }

    /// <summary>A stand-in for logind and a screen saver on the private bus: answers <c>GetSessionByPID</c> and
    /// <c>Inhibit</c>, and sends the signals a test asks for.</summary>
    private sealed class FakeLogind : IAsyncDisposable, IPathMethodHandler
    {
        private readonly DBusConnection _connection;
        private readonly object _gate = new();
        private readonly List<string[]> _inhibits = [];
        private readonly List<Task<int>> _pipes = [];
        private readonly List<AnonymousPipeServerStream> _servers = [];

        private FakeLogind(DBusConnection connection) => _connection = connection;

        /// <summary>Gets the arguments of each Inhibit call, in order.</summary>
        public IReadOnlyList<string[]> Inhibits
        {
            get
            {
                lock (_gate)
                {
                    return [.. _inhibits];
                }
            }
        }

        /// <summary>Gets whether the descriptor given out by the last Inhibit call has been closed by every holder.</summary>
        public bool LastInhibitReleased
        {
            get
            {
                lock (_gate)
                {
                    return _pipes.Count > 0 && _pipes[^1].IsCompleted;
                }
            }
        }

        public string Path => LogindPath;

        public bool HandlesChildPaths => false;

        public static async Task<FakeLogind> StartAsync(string address, bool ownLogind = true, string[]? savers = null)
        {
            var connection = new DBusConnection(address);
            await connection.ConnectAsync();
            var fake = new FakeLogind(connection);
            if (ownLogind)
            {
                connection.AddMethodHandler(fake);
                await connection.RequestNameAsync(Logind, RequestNameOptions.Default);
            }

            // The screen savers of the two desktops, which the watch follows by name.
            foreach (string saver in savers ?? LinuxLockMonitor.ScreenSavers)
            {
                await connection.RequestNameAsync(saver, RequestNameOptions.Default);
            }

            return fake;
        }

        public ValueTask HandleMethodAsync(MethodContext context)
        {
            Message request = context.Request;
            if (request.InterfaceAsString == Manager && request.MemberAsString == "GetSessionByPID")
            {
                using MessageWriter writer = context.CreateReplyWriter("o");
                writer.WriteObjectPath(SessionPath);
                context.Reply(writer.CreateMessage());
            }
            else if (request.InterfaceAsString == Manager && request.MemberAsString == "Inhibit")
            {
                Reader body = request.GetBodyReader();
                string[] arguments = [body.ReadString(), body.ReadString(), body.ReadString(), body.ReadString()];

                // The descriptor is the write end of a pipe: it reads as ended once every holder has closed theirs.
                var server = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.None);
                Task<int> ended = Task.Run(() => server.Read(new byte[1], 0, 1));
                lock (_gate)
                {
                    _inhibits.Add(arguments);
                    _pipes.Add(ended);
                    _servers.Add(server);
                }

                using MessageWriter writer = context.CreateReplyWriter("h");
                writer.WriteHandle(server.ClientSafePipeHandle);
                context.Reply(writer.CreateMessage());
                server.DisposeLocalCopyOfClientHandle(); // this side keeps no write end open
            }
            else
            {
                context.ReplyUnknownMethodError();
            }

            return ValueTask.CompletedTask;
        }

        public void Emit(string path, string interfaceName, string member)
        {
            using MessageWriter writer = _connection.GetMessageWriter();
            writer.WriteSignalHeader(null, path, interfaceName, member, null);
            _connection.TrySendMessage(writer.CreateMessage());
        }

        public void EmitBool(string path, string interfaceName, string member, bool value)
        {
            using MessageWriter writer = _connection.GetMessageWriter();
            writer.WriteSignalHeader(null, path, interfaceName, member, "b");
            writer.WriteBool(value);
            _connection.TrySendMessage(writer.CreateMessage());
        }

        public void EmitText(string path, string interfaceName, string member, string value)
        {
            using MessageWriter writer = _connection.GetMessageWriter();
            writer.WriteSignalHeader(null, path, interfaceName, member, "s");
            writer.WriteString(value);
            _connection.TrySendMessage(writer.CreateMessage());
        }

        public ValueTask DisposeAsync()
        {
            _connection.Dispose();
            lock (_gate)
            {
                // Closing one that is still being read waits for the read, which ends when the holder lets go.
                foreach ((AnonymousPipeServerStream server, Task<int> read) in _servers.Zip(_pipes))
                {
                    _ = read.ContinueWith(_ => server.Dispose(), TaskScheduler.Default);
                }
            }

            return ValueTask.CompletedTask;
        }
    }
}
