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
    /// all addresses, over IPv4 or IPv6. Returns false when nothing listens, when only this account's processes do, or
    /// when the system cannot report it.
    /// </summary>
    public static bool HeldByAnotherAccount(int port) =>
        PortOwnerCheck.ListenerOwner(port) == PortOwnerCheck.Listener.OtherUser;
}
