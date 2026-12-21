using System.IO.Pipes;
using System.Text;
using Xrypt.App.Browser;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Memory;

// One end of the Browser link channel as a process of its own, started by LinuxBrowserLinkProcessTests. It answers with
// one word on standard output, which the test reads.
//   serve <data folder>    the running app: the app's own server with its own peer check, until standard input ends
//   handoff <data folder>  a second launch: the app's client, which checks the server before it sends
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
