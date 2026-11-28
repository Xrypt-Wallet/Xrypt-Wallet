using System.Text;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Money;

/// <summary>Describes a payment request with the recipient and, when given, the amount and its purpose.</summary>
public sealed record MoneroPaymentRequest(string Address, decimal? Amount = null, string Description = "", string RecipientName = "");

/// <summary>
/// Builds and reads "monero:" URIs, the form Monero wallets use in payment links and QR codes, for example
/// <c>monero:&lt;address&gt;?tx_amount=1.25&amp;tx_description=Rent%20July&amp;recipient_name=Alice</c>.
/// <para>
/// The amount is in XMR with a dot as the decimal point. A link with a payment ID (tx_payment_id, superseded by
/// integrated addresses) is rejected instead of being paid without it. The description and recipient name are
/// written by whoever made the link, so they are cleaned with <see cref="ForeignText"/> and shortened. A link that
/// repeats one of the known parameters, or contains a fragment (a raw '#'), is rejected as well, because another
/// reader might take the first of two amounts or stop at the '#' and show a different payment.
/// </para>
/// </summary>
public static partial class MoneroUri
{
    [System.Text.RegularExpressions.GeneratedRegex(@"^[0-9]{1,8}(\.[0-9]{1,12})?$")]
    private static partial System.Text.RegularExpressions.Regex StrictAmount();

    private const string Scheme = "monero:";

    /// <summary>The maximum description length kept, in UTF-16 units. The browser extension shows the same amount.</summary>
    public const int MaxDescriptionLength = 200;

    /// <summary>The maximum recipient name length kept, in UTF-16 units.</summary>
    public const int MaxRecipientLength = 100;

    /// <summary>Returns the URI for <paramref name="request"/>. The address is used unchanged, so the caller validates it first.</summary>
    public static string Build(MoneroPaymentRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var link = new StringBuilder(Scheme).Append(request.Address.Trim());
        char joiner = '?';
        void Add(string name, string value)
        {
            link.Append(joiner).Append(name).Append('=').Append(Uri.EscapeDataString(value));
            joiner = '&';
        }

        if (request.Amount is { } amount && amount > 0m)
        {
            Add("tx_amount", XmrAmount.Format(amount));
        }

        if (!string.IsNullOrWhiteSpace(request.Description))
        {
            Add("tx_description", request.Description.Trim());
        }

        if (!string.IsNullOrWhiteSpace(request.RecipientName))
        {
            Add("recipient_name", request.RecipientName.Trim());
        }

        return link.ToString();
    }

    /// <summary>Returns true when <paramref name="text"/> starts with the monero: scheme, which lets a Send field tell a
    /// pasted payment link from a bare address.</summary>
    public static bool IsUri(string? text) =>
        (text ?? string.Empty).TrimStart().StartsWith(Scheme, StringComparison.OrdinalIgnoreCase);

    /// <summary>Parses a monero: URI. Returns null, with the reason in <paramref name="problem"/>, when the link cannot be paid here.</summary>
    public static MoneroPaymentRequest? TryParse(string? uri, out string? problem)
    {
        problem = null;
        string s = (uri ?? string.Empty).Trim();
        if (!IsUri(s))
        {
            problem = "That is not a monero: payment link.";
            return null;
        }

        s = s[Scheme.Length..];
        if (s.Contains('#', StringComparison.Ordinal))
        {
            problem = "The payment link is malformed.";
            return null;
        }

        if (s.StartsWith("//", StringComparison.Ordinal))
        {
            s = s[2..]; // "monero://" is accepted too
        }

        int queryAt = s.IndexOf('?');
        string address = (queryAt < 0 ? s : s[..queryAt]).Trim();
        if (address.Length == 0)
        {
            problem = "The payment link has no address.";
            return null;
        }

        if (address.Contains(';', StringComparison.Ordinal))
        {
            problem = "Payment links to several addresses are not supported. Ask for one address per payment.";
            return null;
        }

        decimal? amount = null;
        string description = string.Empty;
        string recipient = string.Empty;
        if (queryAt >= 0)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (string pair in s[(queryAt + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int equalsAt = pair.IndexOf('=');
                string name = (equalsAt < 0 ? pair : pair[..equalsAt]).Trim().ToLowerInvariant();
                if ((name is "tx_amount" or "tx_description" or "recipient_name" or "tx_payment_id") && !seen.Add(name))
                {
                    problem = "The payment link gives " + name + " twice, so what it asks for is unclear.";
                    return null;
                }

                string value;
                try
                {
                    value = equalsAt < 0 ? string.Empty : Uri.UnescapeDataString(pair[(equalsAt + 1)..].Replace('+', ' '));
                }
                catch (UriFormatException)
                {
                    problem = "The payment link is malformed.";
                    return null;
                }

                switch (name)
                {
                    case "tx_amount":
                        // A link amount is read more strictly than a typed one (digits and at most one dot),
                        // because "1,500" could mean 1500 or 1.5 and a wrong guess is off by a factor of a thousand.
                        if (!StrictAmount().IsMatch(value.Trim())
                            || !decimal.TryParse(value.Trim(), System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out decimal parsed)
                            || parsed <= 0m || parsed > MoneroRpcClient.MaxXmrAmount)
                        {
                            problem = "The amount in the payment link is not a valid XMR amount.";
                            return null;
                        }

                        amount = parsed;
                        break;
                    case "tx_description":
                        description = Xrypt.Engine.Money.ForeignText.Clean(value, MaxDescriptionLength);
                        break;
                    case "recipient_name":
                        recipient = Xrypt.Engine.Money.ForeignText.Clean(value, MaxRecipientLength);
                        break;
                    case "tx_payment_id":
                        if (value.Trim().Length > 0)
                        {
                            problem = "This payment link uses a payment ID, which this wallet does not send. Ask the recipient for an integrated address or a subaddress instead.";
                            return null;
                        }

                        break;
                    default:
                        break; // the format allows unknown parameters, and they are skipped
                }
            }
        }

        return new MoneroPaymentRequest(address, amount, description, recipient);
    }
}
