using Microsoft.Win32.SafeHandles;
using Tmds.DBus.Protocol;

namespace Xrypt.App;

/// <summary>The real <see cref="ILockBus"/>: this program's own connections to the system bus and the session bus,
/// through Tmds.DBus.Protocol (the package Avalonia's Linux backend uses too, here a direct reference). The signal
/// handlers run on the thread pool, never on a captured context.</summary>
internal sealed class DBusLockBus : ILockBus
{
    private const string Logind = "org.freedesktop.login1";
    private const string LogindPath = "/org/freedesktop/login1";
    private const string ManagerInterface = "org.freedesktop.login1.Manager";
    private const string SessionInterface = "org.freedesktop.login1.Session";

    private readonly string? _systemAddress, _sessionAddress;
    private DBusConnection? _system, _session;

    /// <summary>Creates the bus object without connecting. The addresses default to the ones of this process
    /// (<c>DBUS_SYSTEM_BUS_ADDRESS</c> or the standard socket, and <c>DBUS_SESSION_BUS_ADDRESS</c>); a test names a
    /// private bus.</summary>
    public DBusLockBus(string? systemAddress = null, string? sessionAddress = null)
    {
        _systemAddress = systemAddress;
        _sessionAddress = sessionAddress;
    }

    /// <inheritdoc/>
    public async Task ConnectSystemAsync() => _system = await ConnectAsync(_systemAddress ?? DBusAddress.System, "system").ConfigureAwait(false);

    /// <inheritdoc/>
    public async Task ConnectSessionAsync() => _session = await ConnectAsync(_sessionAddress ?? DBusAddress.Session, "session").ConfigureAwait(false);

    private static async Task<DBusConnection> ConnectAsync(string? address, string which)
    {
        if (string.IsNullOrEmpty(address))
        {
            throw new InvalidOperationException("There is no " + which + " bus address.");
        }

        var connection = new DBusConnection(address);
        try
        {
            await connection.ConnectAsync().ConfigureAwait(false);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    /// <inheritdoc/>
    public async Task<string?> FindSessionAsync()
    {
        DBusConnection system = _system ?? throw new InvalidOperationException("Not connected to the system bus.");
        try
        {
            return await CallForPathAsync(system, PathCall("GetSessionByPID", (uint)Environment.ProcessId, null)).ConfigureAwait(false);
        }
        catch (DBusErrorReplyException)
        {
            // A program started by a service or a cron job is in no login session; the one in the environment is the
            // next best answer.
            string? id = Environment.GetEnvironmentVariable("XDG_SESSION_ID");
            if (string.IsNullOrEmpty(id))
            {
                return null;
            }

            try
            {
                return await CallForPathAsync(system, PathCall("GetSession", 0, id)).ConfigureAwait(false);
            }
            catch (DBusErrorReplyException)
            {
                return null;
            }
        }
    }

    // The writer is a struct that must not be copied, so each message is written in one place.
    private MessageBuffer PathCall(string method, uint pid, string? id)
    {
        DBusConnection system = _system ?? throw new InvalidOperationException("Not connected to the system bus.");
        using MessageWriter writer = system.GetMessageWriter();
        writer.WriteMethodCallHeader(Logind, LogindPath, ManagerInterface, method, id is null ? "u" : "s", MessageFlags.None);
        if (id is null)
        {
            writer.WriteUInt32(pid);
        }
        else
        {
            writer.WriteString(id);
        }

        return writer.CreateMessage();
    }

    private static Task<string> CallForPathAsync(DBusConnection connection, MessageBuffer message) =>
        connection.CallMethodAsync(message, static (Message reply, object? _) => reply.GetBodyReader().ReadObjectPathAsString(), null);

    /// <inheritdoc/>
    public async Task<IDisposable> WatchSessionLockAsync(string sessionPath, Action onLock)
    {
        DBusConnection system = _system ?? throw new InvalidOperationException("Not connected to the system bus.");
        // The signal has no arguments; the reader reads nothing. A notification that holds no value (the connection closed, the
        // owner of the name changed) is not a signal, and its Exception must not be read unless IsCompletion says it is there.
        return await system.WatchSignalAsync(Logind, sessionPath, SessionInterface, "Lock", static (Message _, object? _) => true,
            (Notification<bool> note) =>
            {
                if (note.HasValue)
                {
                    onLock();
                }
            }, ObserverFlags.None, false, null).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task<IDisposable> WatchSleepAsync(Action<bool> onPrepareForSleep)
    {
        DBusConnection system = _system ?? throw new InvalidOperationException("Not connected to the system bus.");
        return await system.WatchSignalAsync(Logind, LogindPath, ManagerInterface, "PrepareForSleep", static (Message message, object? _) => message.GetBodyReader().ReadBool(),
            (Notification<bool> note) =>
            {
                if (note.HasValue)
                {
                    onPrepareForSleep(note.Value);
                }
            }, ObserverFlags.None, false, null).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task<IDisposable> TakeSleepDelayAsync()
    {
        DBusConnection system = _system ?? throw new InvalidOperationException("Not connected to the system bus.");
        // The reply carries a file descriptor; logind holds the lock for as long as it is open.
        SafeFileHandle handle = await system.CallMethodAsync(InhibitMessage(system), static (Message message, object? _) => message.GetBodyReader().ReadHandle<SafeFileHandle>(), null).ConfigureAwait(false);
        return handle;
    }

    private static MessageBuffer InhibitMessage(DBusConnection system)
    {
        using MessageWriter writer = system.GetMessageWriter();
        writer.WriteMethodCallHeader(Logind, LogindPath, ManagerInterface, "Inhibit", "ssss", MessageFlags.None);
        writer.WriteString("sleep");
        writer.WriteString("Xrypt");
        writer.WriteString("Lock the wallet before sleep");
        writer.WriteString("delay");
        return writer.CreateMessage();
    }

    /// <inheritdoc/>
    public async Task<IDisposable> WatchScreenSaverAsync(string interfaceName, Action<bool> onActiveChanged)
    {
        DBusConnection session = _session ?? throw new InvalidOperationException("Not connected to the session bus.");

        // The service of the same name as the interface (that is where each desktop puts its screen saver), on any
        // path: KDE sends on two, GNOME on its own. A service that appears later is covered.
        return await session.WatchSignalAsync(interfaceName, null, interfaceName, "ActiveChanged", static (Message message, object? _) => message.GetBodyReader().ReadBool(),
            (Notification<bool> note) =>
            {
                if (note.HasValue)
                {
                    onActiveChanged(note.Value);
                }
            }, ObserverFlags.None, false, null).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _system?.Dispose();
        _session?.Dispose();
        _system = _session = null;
    }
}
