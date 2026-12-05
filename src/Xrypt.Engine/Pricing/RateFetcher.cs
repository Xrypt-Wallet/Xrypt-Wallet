using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Pricing;

/// <summary>Reports why no rate was fetched. The message is always fixed text and never contains anything the service returned.</summary>
public sealed class RateException(string message) : Exception(message);

/// <summary>
/// Sends a single request to a price service. The request always travels over the wallet's SOCKS route (built-in Tor
/// or the user's proxy) and never directly, using the program's single HTTP client
/// (<see cref="MoneroDiagnostics.DaemonClient"/>, which follows no redirects and ignores the system proxy). The target is
/// the adapter's fixed https host and path. The whole exchange is limited to 10 seconds and 32 KiB, and the body is
/// accepted only in the shape the service documents.
/// </summary>
public sealed class RateFetcher
{
    /// <summary>The time limit for the request and its response together.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    /// <summary>The largest response body read. A real rate response is a few hundred bytes.</summary>
    public const int MaxBodyBytes = 32 * 1024;

    private readonly Func<string, HttpClient> _clientFor;

    /// <param name="clientFactory">Creates the client for a proxy ("host:port"); tests replace it. The default is the program's own client.</param>
    public RateFetcher(Func<string, HttpClient>? clientFactory = null) =>
        _clientFor = clientFactory ?? (proxy => MoneroDiagnostics.DaemonClient(proxy, Timeout));

    /// <summary>Fetches the rates <paramref name="adapter"/> provides with one request over <paramref name="proxy"/>
    /// ("host:port"). Nothing is sent when there is no proxy.</summary>
    /// <exception cref="RateException">Thrown when there is no route or no response, the response does not have the
    /// documented shape, or it holds no rate for <paramref name="currency"/>.</exception>
    public async Task<IReadOnlyDictionary<string, decimal>> FetchAsync(RateAdapter adapter, string currency, string? proxy, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(proxy))
        {
            throw new RateException("No rate was requested because there is no private route (Tor or a SOCKS proxy).");
        }

        if (!adapter.Supports(currency))
        {
            throw new RateException("The service has no quote for that currency.");
        }

        Uri uri = adapter.RequestUri(currency);
        if (uri.Scheme != Uri.UriSchemeHttps || !string.Equals(uri.Host, adapter.Host, StringComparison.Ordinal) || uri.UserInfo.Length > 0)
        {
            throw new RateException("The request URI does not point at the service host.");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(Timeout);
        try
        {
            using HttpClient http = _clientFor(proxy.Trim());
            using HttpResponseMessage response = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (response.StatusCode != System.Net.HttpStatusCode.OK)
            {
                throw new RateException($"The service returned HTTP {(int)response.StatusCode}.");
            }

            if (response.Content.Headers.ContentLength is > MaxBodyBytes)
            {
                throw new RateException("The response is larger than any rate response.");
            }

            byte[] body = await ReadCappedAsync(await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false), deadline.Token).ConfigureAwait(false);
            if (!adapter.TryParse(currency, body, out IReadOnlyDictionary<string, decimal> rates) || rates.Count == 0)
            {
                throw new RateException("The response does not match the documented format.");
            }

            if (!adapter.AnswersAllCurrencies && !rates.ContainsKey(currency))
            {
                throw new RateException("The response holds no rate for the selected currency.");
            }

            return rates;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new RateException("The service did not respond within the time limit.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            // An IOException (HttpIOException) is a connection reset or broken framing while the body is read.
            throw new RateException("The service was unreachable.");
        }
    }

    private static async Task<byte[]> ReadCappedAsync(Stream stream, CancellationToken ct)
    {
        await using (stream.ConfigureAwait(false))
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[4096];
            int read;
            while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxBodyBytes)
                {
                    throw new RateException("The response is larger than any rate response.");
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
    }
}
