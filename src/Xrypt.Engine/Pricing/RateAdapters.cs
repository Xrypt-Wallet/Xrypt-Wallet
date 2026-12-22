using System.Globalization;
using System.Text.Json;

namespace Xrypt.Engine.Pricing;

/// <summary>Lists the currencies a balance can be shown in next to XMR. An empty selection means XMR alone.</summary>
public static class FiatCurrencies
{
    public static readonly IReadOnlyList<string> All = ["USD", "CAD", "EUR", "GBP"];

    public static bool IsKnown(string? code) => code is not null && All.Contains(code, StringComparer.Ordinal);
}

/// <summary>
/// Describes a selectable price service: a fixed https host and path, no API key, and a strict parser for the
/// response. Custom addresses and custom providers are not supported, so any choice can only reach the host declared
/// here. A currency the service does not quote for XMR is not offered, and it is never derived from another rate.
/// </summary>
public abstract class RateAdapter
{
    /// <summary>Gets the identifier stored in settings.json.</summary>
    public abstract string Id { get; }

    public abstract string Name { get; }

    /// <summary>Gets the single host that requests are sent to.</summary>
    public abstract string Host { get; }

    /// <summary>Gets the line shown in Settings that says what the service can observe.</summary>
    public abstract string Note { get; }

    /// <summary>Gets the currencies the service quotes XMR in.</summary>
    public abstract IReadOnlyList<string> Currencies { get; }

    /// <summary>Gets whether one response covers every entry in <see cref="Currencies"/>. When false, each request
    /// names only the selected currency, because the service accepts a single pair or at most three quotes.</summary>
    public abstract bool AnswersAllCurrencies { get; }

    public bool Supports(string? currency) => currency is not null && Currencies.Contains(currency, StringComparer.Ordinal);

    /// <summary>Returns the request URI for <paramref name="currency"/>, which a service that quotes every currency at once ignores.</summary>
    public abstract Uri RequestUri(string currency);

    /// <summary>Parses a response. Returns false, with <paramref name="rates"/> empty, unless the body has exactly the
    /// documented shape. A currency absent from a valid response is omitted from <paramref name="rates"/>.</summary>
    public abstract bool TryParse(string currency, ReadOnlySpan<byte> body, out IReadOnlyDictionary<string, decimal> rates);

    /// <summary>Returns true for a plausible price of 1 XMR, above zero and below one billion; any other value is treated as bad data.</summary>
    internal static bool IsSane(decimal price) => price > 0m && price < 1_000_000_000m;

    internal static readonly JsonDocumentOptions ReadOptions = new() { MaxDepth = 8, AllowTrailingCommas = false };

    protected static readonly IReadOnlyDictionary<string, decimal> None = new Dictionary<string, decimal>();
}

/// <summary>Reads the keyless CoinGecko endpoint. GET /api/v3/simple/price?ids=monero&amp;vs_currencies=usd,cad,eur,gbp
/// returns {"monero":{"usd":1.0,...}}.</summary>
public sealed class CoinGeckoAdapter : RateAdapter
{
    public override string Id => "coingecko";

    public override string Name => "CoinGecko";

    public override string Host => "api.coingecko.com";

    public override string Note =>
        "CoinGecko sees one request every 5 minutes, coming from your route's exit address. Its keyless service is shared and allows only a few requests a minute.";

    public override IReadOnlyList<string> Currencies => FiatCurrencies.All;

    public override bool AnswersAllCurrencies => true;

    public override Uri RequestUri(string currency) =>
        new("https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd,cad,eur,gbp");

    public override bool TryParse(string currency, ReadOnlySpan<byte> body, out IReadOnlyDictionary<string, decimal> rates)
    {
        rates = None;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body.ToArray(), ReadOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("monero", out JsonElement monero)
                || monero.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var found = new Dictionary<string, decimal>(StringComparer.Ordinal);
            foreach (string code in Currencies)
            {
                if (!monero.TryGetProperty(code.ToLowerInvariant(), out JsonElement price))
                {
                    continue; // a currency the service did not quote is not offered in the selector
                }

                if (price.ValueKind != JsonValueKind.Number || !price.TryGetDecimal(out decimal value) || !IsSane(value))
                {
                    return false; // one quote of the wrong type or size discards the whole response
                }

                found[code] = value;
            }

            rates = found;
            return found.Count > 0;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) // the second for text that is no valid Unicode
        {
            return false;
        }
    }
}

/// <summary>Reads the free Coinpaprika endpoint. GET /v1/tickers/xmr-monero?quotes=CAD returns
/// {"id":"xmr-monero","quotes":{"CAD":{"price":1.0,...}}}. A request accepts at most three quotes, so only the selected one is requested.</summary>
public sealed class CoinpaprikaAdapter : RateAdapter
{
    public override string Id => "coinpaprika";

    public override string Name => "Coinpaprika";

    public override string Host => "api.coinpaprika.com";

    public override string Note =>
        "Coinpaprika sees one request every 5 minutes, coming from your route's exit address, and the currency you picked.";

    public override IReadOnlyList<string> Currencies => FiatCurrencies.All;

    public override bool AnswersAllCurrencies => false;

    public override Uri RequestUri(string currency)
    {
        if (!Supports(currency))
        {
            throw new ArgumentException("Not a currency this service is asked for.", nameof(currency));
        }

        return new Uri("https://api.coinpaprika.com/v1/tickers/xmr-monero?quotes=" + currency);
    }

    public override bool TryParse(string currency, ReadOnlySpan<byte> body, out IReadOnlyDictionary<string, decimal> rates)
    {
        rates = None;
        if (!Supports(currency))
        {
            return false;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(body.ToArray(), ReadOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("id", out JsonElement id) || id.ValueKind != JsonValueKind.String || id.GetString() != "xmr-monero"
                || !root.TryGetProperty("quotes", out JsonElement quotes) || quotes.ValueKind != JsonValueKind.Object
                || !quotes.TryGetProperty(currency, out JsonElement quote) || quote.ValueKind != JsonValueKind.Object
                || !quote.TryGetProperty("price", out JsonElement price) || price.ValueKind != JsonValueKind.Number
                || !price.TryGetDecimal(out decimal value) || !IsSane(value))
            {
                return false;
            }

            rates = new Dictionary<string, decimal>(StringComparer.Ordinal) { [currency] = value };
            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) // the second for text that is no valid Unicode
        {
            return false;
        }
    }
}

/// <summary>Reads the public Kraken ticker. GET /0/public/Ticker?pair=XMRUSD&amp;assetVersion=1 returns
/// {"error":[],"result":{"XMR/USD":{"c":["123.45","0.5"],...}}}. Kraken lists XMR against USD and EUR alone.</summary>
public sealed class KrakenAdapter : RateAdapter
{
    public override string Id => "kraken";

    public override string Name => "Kraken";

    public override string Host => "api.kraken.com";

    public override string Note =>
        "Kraken sees one request every 5 minutes, coming from your route's exit address, and the currency you picked. It quotes USD and EUR only.";

    private static readonly IReadOnlyList<string> Quoted = ["USD", "EUR"];

    public override IReadOnlyList<string> Currencies => Quoted;

    public override bool AnswersAllCurrencies => false;

    public override Uri RequestUri(string currency)
    {
        if (!Supports(currency))
        {
            throw new ArgumentException("Not a currency this service is asked for.", nameof(currency));
        }

        return new Uri("https://api.kraken.com/0/public/Ticker?pair=XMR" + currency + "&assetVersion=1");
    }

    public override bool TryParse(string currency, ReadOnlySpan<byte> body, out IReadOnlyDictionary<string, decimal> rates)
    {
        rates = None;
        if (!Supports(currency))
        {
            return false;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(body.ToArray(), ReadOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("error", out JsonElement error) || error.ValueKind != JsonValueKind.Array || error.GetArrayLength() != 0
                || !root.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Object
                || !result.TryGetProperty("XMR/" + currency, out JsonElement pair) || pair.ValueKind != JsonValueKind.Object
                || !pair.TryGetProperty("c", out JsonElement last) || last.ValueKind != JsonValueKind.Array || last.GetArrayLength() < 1)
            {
                return false;
            }

            // Kraken documents the price as a string, so a JSON number in that place is rejected as a different shape.
            JsonElement first = last[0];
            if (first.ValueKind != JsonValueKind.String
                || !decimal.TryParse(first.GetString(), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out decimal value)
                || !IsSane(value))
            {
                return false;
            }

            rates = new Dictionary<string, decimal>(StringComparer.Ordinal) { [currency] = value };
            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) // the second for text that is no valid Unicode
        {
            return false;
        }
    }
}

/// <summary>Holds the complete, closed list of selectable price services.</summary>
public static class RateAdapters
{
    public static readonly IReadOnlyList<RateAdapter> All = [new CoinGeckoAdapter(), new CoinpaprikaAdapter(), new KrakenAdapter()];

    /// <summary>Returns the service for a settings.json value, or null for an empty, unknown or differently cased value, in which case nothing is fetched.</summary>
    public static RateAdapter? Find(string? id) => All.FirstOrDefault(a => string.Equals(a.Id, id, StringComparison.Ordinal));
}
