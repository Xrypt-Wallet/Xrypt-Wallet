using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace Xrypt.Ui;

/// <summary>
/// Drives the private regtest chain the scenario runs on (<c>monerod --regtest --offline</c>). Mining is the one
/// action taken outside the UI, and it stands in for someone paying this wallet.
/// </summary>
public sealed class TestChain : IDisposable
{
    private readonly HttpClient _http = new(new HttpClientHandler { UseProxy = false }) { Timeout = TimeSpan.FromMinutes(2) };
    private readonly Uri _jsonRpc;

    public TestChain(string daemonUrl)
    {
        DaemonUrl = daemonUrl.TrimEnd('/');
        _jsonRpc = new Uri(DaemonUrl + "/json_rpc");
    }

    public string DaemonUrl { get; }

    /// <summary>Mines <paramref name="blocks"/> blocks that pay their rewards to <paramref name="address"/>.</summary>
    public async Task MineAsync(string address, int blocks)
    {
        // StringContent is used instead of PostAsJsonAsync, because the HTTP server of monerod reads a chunked body as empty.
        string body = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = "0",
            method = "generateblocks",
            @params = new { amount_of_blocks = blocks, wallet_address = address },
        });
        using var content = new StringContent(body, Encoding.UTF8, "application/json");
        using HttpResponseMessage resp = await _http.PostAsync(_jsonRpc, content);
        resp.EnsureSuccessStatusCode();
        using JsonDocument doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        if (doc.RootElement.TryGetProperty("error", out JsonElement err))
        {
            throw new InvalidOperationException("generateblocks failed: " + err);
        }
    }

    public async Task<ulong> HeightAsync()
    {
        using JsonDocument doc = JsonDocument.Parse(await _http.GetStringAsync(DaemonUrl + "/get_height"));
        return doc.RootElement.GetProperty("height").GetUInt64();
    }

    public void Dispose() => _http.Dispose();
}
