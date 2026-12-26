using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using Xrypt.App.Browser;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;

// One end of the Browser link channel as a process of its own, started by LinuxBrowserLinkProcessTests. It answers with
// one word on standard output, which the test reads.
//   serve <data folder>    the running app: the app's own server with its own peer check, until standard input ends
//   serve-closed <data folder>
//                          the running app under Enhanced Security: closed to other programs, with the app's own relay
//                          holding the channel. It prints the relay's process id after "ready", and "stopped" when the
//                          relay ends
//   relay <data folder> <socket>
//                          that relay
//   closed <data folder>   the running app closed the same way, but answering itself, as it must not
//   reexec                 the app's start with Enhanced Security: starts itself again without the diagnostics port
//   let-in exec            a first start in which something has let every program of the user trace this process, as a
//                          library loaded through the diagnostics port can. It then starts itself again as the app does
//   let-in start           the same, started again in another way, by a start that does first what the app does first
//   closed-state           closes itself as the app does and says what came of it
//   hidden-backend         starts a closed program as the wallet backend is started and says what can be seen of it
//   handoff <data folder>  a second launch: the app's client, which checks the server before it sends
//   handoff-longest <data folder>
//                          the same with the longest monero: link, whose characters take six bytes each on the channel
//   intrude <data folder>  any program of the user: connects without checking anything, after a line on standard input
//   parent                 the native host's check of the program that started it
var request = new CompanionRequest("q", CompanionRequestType.Status, CompanionCaller.Chrome);
byte[] line = CompanionProtocol.Serialize(request);

if (args is ["parent"])
{
    Console.WriteLine($"chrome={BrowserParent.IsVerified(CompanionCaller.Chrome)} firefox={BrowserParent.IsVerified(CompanionCaller.Firefox)} "
                      + $"replaced={BrowserParent.ParentWasReplaced(CompanionCaller.Firefox)}");
    return 0;
}

if (args is ["relay", var relayData, var socket] && OperatingSystem.IsLinux())
{
    return await CompanionRelay.RunAsync(CompanionEndpoint.ForDataDirectory(relayData), Environment.ProcessPath, socket);
}

if (args is ["reexec", ..])
{
    int before = Environment.ProcessId;
    if (!ProcessHardening.DiagnosticsPortClosed)
    {
        Console.WriteLine($"first {before}");
        ProcessHardening.CloseDiagnosticsPort();
        Console.WriteLine("not started again");
        return 1;
    }

    Console.WriteLine($"second {before} {string.Join('|', args[1..])} {Environment.GetEnvironmentVariable("XRYPT_STUB")}");
    Console.ReadLine();
    return 0;
}

if (args is ["let-in", var again] && OperatingSystem.IsLinux())
{
    if (!ProcessHardening.DiagnosticsPortClosed)
    {
        _ = prctl(0x59616D61, nuint.MaxValue, 0, 0, 0); // PR_SET_PTRACER, PR_SET_PTRACER_ANY
        Console.WriteLine("first");
        Console.ReadLine();
        if (again == "exec")
        {
            ProcessHardening.CloseDiagnosticsPort();
        }
        else
        {
            _ = setenv("DOTNET_EnableDiagnostics", "0", 1);
            _ = execv(Environment.ProcessPath!, [Environment.ProcessPath, .. args, null]);
        }

        Console.WriteLine("not started again");
        return 1;
    }

    if (again == "start")
    {
        ProcessHardening.TakeBackTracing();
    }

    Console.WriteLine("second");
    Console.ReadLine();
    return 0;
}

if (args is ["closed-state"])
{
    ProcessHardening.Enable();
    Console.WriteLine($"closed={ProcessHardening.SelfProtected} contained={ProcessHardening.InsideAccountNamespace}");
    Console.ReadLine();
    return 0;
}

if (args is ["hidden-backend"] && OperatingSystem.IsLinux())
{
    using ClosedBackend.Copies copies = ClosedBackend.Prepare("/bin/sleep", null)!;
    using Process child = Process.Start(new ProcessStartInfo(copies.Backend, "60") { UseShellExecute = false })!;
    Console.WriteLine(await ClosedBackend.LookOnceRunningAsync(child, copies.Backend, CancellationToken.None));
    child.Kill();
    return 0;
}

if (args is not [string mode, string data])
{
    return 2;
}

// What the app does to its own process at start, before the channel: the other end reads this process through /proc, so
// anything that hides it from the user's own programs must show up in these tests.
CrashDumps.Suppress();
CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(data);

switch (mode)
{
    case "serve":
        await using (var server = new CompanionServer(endpoint, asked => Task.FromResult(CompanionProtocol.Ok(asked.Id))))
        {
            server.Start();
            Console.WriteLine("ready");
            while (Console.ReadLine() is not null)
            {
            }
        }

        return 0;

    case "serve-closed":
        await using (CompanionRelay? relay = await CompanionRelay.StartAsync(Environment.ProcessPath!, ["relay", data], TimeSpan.FromSeconds(30)))
        {
            ProcessHardening.Enable();
            if (relay is null || !ProcessHardening.SelfProtected)
            {
                Console.WriteLine("failed");
                return 1;
            }

            relay.Stopped += () => Console.WriteLine("stopped");
            relay.Serve(asked => Task.FromResult(CompanionProtocol.Ok(asked.Id)));
            Console.WriteLine("ready");
            Console.WriteLine(relay.ProcessId);
            while (Console.ReadLine() is not null)
            {
            }
        }

        return 0;

    case "closed":
        ProcessHardening.Enable();
        goto case "serve";

    case "handoff-longest":
        const string Head = "monero:44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A?tx_description=";
        line = CompanionProtocol.Serialize(new CompanionRequest("q", CompanionRequestType.Pay, CompanionCaller.Link,
            Head + new string('+', CompanionProtocol.MaxUriLength - Head.Length)));
        goto case "handoff";

    case "handoff":
        try
        {
            byte[]? reply = await CompanionClient.SendAsync(endpoint, line, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
            Console.WriteLine(reply is null ? "no-server" : "answered");
        }
        catch (CompanionProgramReplacedException)
        {
            Console.WriteLine("replaced");
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine("refused");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            Console.WriteLine("closed");
        }

        return 0;

    case "intrude":
        Console.WriteLine("started");
        Console.ReadLine();
        await using (var pipe = new NamedPipeClientStream(".", endpoint.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await pipe.ConnectAsync(10_000);
            using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
            string? reply = null;
            try
            {
                await pipe.WriteAsync((byte[])[.. line, (byte)'\n']);
                reply = await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
            }
            catch (IOException)
            {
                // the server closed the connection without reading what was sent
            }

            Console.WriteLine(reply is null ? "closed" : "answered");
        }

        return 0;

    default:
        return 2;
}

[DllImport("libc")]
static extern int prctl(int option, nuint arg2, nuint arg3, nuint arg4, nuint arg5);

[DllImport("libc")]
static extern int setenv(string name, string value, int overwrite);

[DllImport("libc")]
static extern int execv(string path, string?[] arguments);
