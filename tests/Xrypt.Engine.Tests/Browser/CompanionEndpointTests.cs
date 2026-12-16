using System.Text;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the local channel over a real pipe (Windows) or socket (elsewhere), limited to the same user.</summary>
public sealed class CompanionEndpointTests : IDisposable
{
    private readonly string _data = Directory.CreateTempSubdirectory("xrt-ep-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_data, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void EachDataFolderGetsItsOwnEndpoint()
    {
        string other = Path.Combine(_data, "other");
        Assert.NotEqual(CompanionEndpoint.ForDataDirectory(_data).PipeName, CompanionEndpoint.ForDataDirectory(other).PipeName);
        Assert.Equal(CompanionEndpoint.ForDataDirectory(_data).PipeName, CompanionEndpoint.ForDataDirectory(_data + Path.DirectorySeparatorChar).PipeName);
        if (!OperatingSystem.IsWindows())
        {
            string name = CompanionEndpoint.ForDataDirectory(_data).PipeName;
            Assert.True(Path.IsPathFullyQualified(name));
            Assert.True(Encoding.UTF8.GetByteCount(name) < 104, "a Unix socket path must stay short: " + name);
            Assert.False(name.StartsWith(Path.GetTempPath(), StringComparison.Ordinal) && !name.StartsWith(_data, StringComparison.Ordinal),
                "the socket must not sit in the shared temp folder: " + name);
        }
    }

    [Fact]
    public async Task ARequestLineGetsItsReplyLine()
    {
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        await using var server = endpoint.CreateServer(maxInstances: 1);
        Task serve = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            byte[]? line = await CompanionWire.ReadLineAsync(server, CompanionProtocol.MaxRequestBytes);
            await CompanionWire.WriteLineAsync(server, Encoding.UTF8.GetBytes("{\"echo\":" + Encoding.UTF8.GetString(line!) + "}"));
        });

        byte[]? reply = await CompanionClient.SendAsync(endpoint, "{\"v\":1}"u8.ToArray(), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        await serve;

        Assert.Equal("{\"echo\":{\"v\":1}}", Encoding.UTF8.GetString(reply!));
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = File.GetUnixFileMode(endpoint.PipeName);
            Assert.Equal(UnixFileMode.None, mode & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite));
        }
    }

    [Fact]
    public async Task OnWindowsTheFirstInstanceFailsWhenTheNameIsTaken()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        await using var squatter = endpoint.CreateServer(maxInstances: 4);
        Exception refused = Assert.ThrowsAny<Exception>(() => endpoint.CreateServer(maxInstances: 4, first: true).Dispose());
        Assert.True(refused is UnauthorizedAccessException or IOException, refused.GetType().Name);
        endpoint.CreateServer(maxInstances: 4).Dispose(); // a later instance that is not the first succeeds
    }

    [Fact]
    public async Task SendRefusesAForeignServerBeforeWriting()
    {
        // On Linux and macOS this needs the check of the peer's program (CurrentUserOnly compares the user alone).
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        await using var server = endpoint.CreateServer(maxInstances: 1);
        Task<byte[]?> read = Task.Run(async () =>
        {
            try
            {
                await server.WaitForConnectionAsync();
                return await CompanionWire.ReadLineAsync(server, CompanionProtocol.MaxRequestBytes);
            }
            catch (IOException)
            {
                return null;
            }
        });

        string expectedWrongExe = Path.Combine(_data, OperatingSystem.IsWindows() ? "different-program.exe" : "different-program");
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            CompanionClient.SendAsync(endpoint, "{\"v\":1}"u8.ToArray(), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), expectedWrongExe));

        Assert.Null(await read);
    }

    [Fact]
    public async Task NobodyListeningIsNullNotAnError()
    {
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(Path.Combine(_data, "nobody-here"));
        Assert.Null(await CompanionClient.SendAsync(endpoint, "{}"u8.ToArray(), TimeSpan.FromMilliseconds(300), TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public async Task AServerThatNeverRepliesTimesOut()
    {
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        await using var server = endpoint.CreateServer(maxInstances: 1);
        Task accept = server.WaitForConnectionAsync();

        await Assert.ThrowsAsync<TimeoutException>(() =>
            CompanionClient.SendAsync(endpoint, "{}"u8.ToArray(), TimeSpan.FromSeconds(5), TimeSpan.FromMilliseconds(400)));
        await accept;
    }

    [Fact]
    public async Task ASocketLeftByACrashDoesNotBlockTheNextStart()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // a pipe ends with the process that created it
        }

        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        File.WriteAllText(endpoint.PipeName, "left behind");
        endpoint.RemoveLeftoverSocket();
        await using var server = endpoint.CreateServer(maxInstances: 1, first: true);
        Assert.True(File.Exists(endpoint.PipeName));
    }
}
