using System.Net;
using System.Net.Sockets;

namespace Xrypt.Engine.Tests;

/// <summary>Provides loopback ports this process bound and released, for checks that need a port without a listener.
/// The listener tables cover the whole machine and tests run in parallel, so another listener may grab a freed port
/// before the check reads it; a check that fails for one port is retried on fresh ports. Only a failure on every port
/// counts, so a rule that is wrong for free ports still fails.</summary>
internal static class FreedPorts
{
    /// <summary>Returns whether <paramref name="holds"/> is true for <paramref name="first"/> (already released by the caller)
    /// or, failing that, for one of up to <paramref name="tries"/> further ports bound and released immediately.</summary>
    public static bool HoldsForAFreedPort(int first, Func<int, bool> holds, int tries = 10)
    {
        if (holds(first))
        {
            return true;
        }

        for (int i = 0; i < tries; i++)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            if (holds(port))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns whether <paramref name="holds"/> completes with true for <paramref name="first"/> or for one of up
    /// to <paramref name="tries"/> further freed ports, as <see cref="HoldsForAFreedPort"/> does.</summary>
    public static async Task<bool> HoldsForAFreedPortAsync(int first, Func<int, Task<bool>> holds, int tries = 10)
    {
        if (await holds(first))
        {
            return true;
        }

        for (int i = 0; i < tries; i++)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            if (await holds(port))
            {
                return true;
            }
        }

        return false;
    }
}
