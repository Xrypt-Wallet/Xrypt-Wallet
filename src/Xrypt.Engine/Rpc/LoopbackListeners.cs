namespace Xrypt.Engine.Rpc;

/// <summary>
/// Identifies who listens on a loopback port that belongs to the program, such as the built-in Tor ports. Once the
/// program releases such a port, another account on the same computer could bind it and receive whatever is still
/// sent there.
/// </summary>
public static class LoopbackListeners
{
    /// <summary>
    /// Returns true when a process of another account listens on <paramref name="port"/>, on a loopback address or on
    /// all addresses, over IPv4 or IPv6, and also when the system cannot report who does twice in a row (S1-09), since
    /// the caller asks only about a port it could not bind. Returns false when nothing listens or when only this
    /// account's processes do.
    /// </summary>
    public static bool HeldByAnotherAccount(int port) => HeldByAnotherAccount(port, PortOwnerCheck.ListenerOwner);

    internal static bool HeldByAnotherAccount(int port, Func<int, PortOwnerCheck.Listener> ownerOf) =>
        ownerOf(port) switch
        {
            PortOwnerCheck.Listener.OtherUser => true,
            PortOwnerCheck.Listener.Unknown => ownerOf(port) is PortOwnerCheck.Listener.OtherUser or PortOwnerCheck.Listener.Unknown,
            _ => false,
        };
}
