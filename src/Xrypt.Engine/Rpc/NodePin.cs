using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Reads and checks the certificate fingerprints that pin an https:// node. A pin is the SHA-256 of the node's leaf
/// certificate in DER form, kept as 64 lower-case hex digits. That is the value monero-wallet-rpc compares for
/// <c>--daemon-ssl-allowed-fingerprints</c> and the one <c>openssl x509 -noout -fingerprint -sha256</c> prints.
/// </summary>
public static class NodePin
{
    /// <summary>The number of hex digits in a pin.</summary>
    public const int Length = 64;

    /// <summary>Returns whether <paramref name="pin"/> is in the stored form, 64 lower-case hex digits.</summary>
    public static bool IsPin(string? pin) =>
        pin is { Length: Length } && pin.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    /// <summary>
    /// Reads a fingerprint as a user types or pastes it: hex digits in any case, with or without colons and white
    /// space, optionally after a label that ends in '=' (as openssl prints "sha256 Fingerprint=AB:CD:..."). Returns
    /// false unless exactly 64 hex digits remain.
    /// </summary>
    public static bool TryParse(string? text, out string pin)
    {
        pin = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string value = text;
        int label = value.LastIndexOf('=');
        if (label >= 0)
        {
            value = value[(label + 1)..];
        }

        var digits = new StringBuilder(Length);
        foreach (char c in value)
        {
            if (c == ':' || char.IsWhiteSpace(c))
            {
                continue;
            }

            if (!Uri.IsHexDigit(c) || digits.Length == Length)
            {
                return false;
            }

            digits.Append(char.ToLowerInvariant(c));
        }

        if (digits.Length != Length)
        {
            return false;
        }

        pin = digits.ToString();
        return true;
    }

    /// <summary>Returns the pin of <paramref name="certificate"/>.</summary>
    public static string Of(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData()));
    }

    /// <summary>Returns whether the node at <paramref name="address"/> can be pinned: an https:// address on a host
    /// that is not an .onion or .i2p name, because Tor and I2P already authenticate those by their name.</summary>
    public static bool CanPin(string? address) =>
        DaemonAddress.TryParse(address, out Uri uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && !uri.IdnHost.EndsWith(".onion", StringComparison.OrdinalIgnoreCase)
        && !uri.IdnHost.EndsWith(".i2p", StringComparison.OrdinalIgnoreCase);

    /// <summary>Returns a pin in 16 groups of four digits, the form the screen shows.</summary>
    public static string Grouped(string pin)
    {
        ArgumentNullException.ThrowIfNull(pin);
        return string.Join(' ', pin.Chunk(4).Select(group => new string(group)));
    }
}

/// <summary>Accepts a node's TLS certificate only when its leaf is the pinned one, and records the certificate it
/// refused.</summary>
internal sealed class PinCheck(string pin)
{
    private string? _refused;

    /// <summary>Gets the pin of the certificate the last handshake refused (an empty string when the node showed
    /// none), or null when nothing was refused.</summary>
    public string? Refused => Volatile.Read(ref _refused);

    /// <summary>Returns whether <paramref name="certificate"/> is the pinned one. A pin and a fingerprint are public
    /// values, so the comparison need not run in constant time.</summary>
    public bool Accept(X509Certificate? certificate)
    {
        string shown = certificate is null ? string.Empty : NodePin.Of(certificate);
        if (string.Equals(shown, pin, StringComparison.Ordinal))
        {
            return true;
        }

        Volatile.Write(ref _refused, shown);
        return false;
    }
}

/// <summary>
/// Signals that a node with a pinned certificate answered with another certificate. The connection was refused during
/// the handshake, so nothing was sent to the node.
/// </summary>
public sealed class NodeCertificateChangedException : InvalidOperationException
{
    public NodeCertificateChangedException(string fingerprint)
        : base("The node answered with another certificate than the one pinned for it.")
    {
        Fingerprint = fingerprint ?? string.Empty;
    }

    /// <summary>Gets the pin of the certificate the node showed, or an empty string when it showed none.</summary>
    public string Fingerprint { get; }
}

/// <summary>Describes the certificate a node showed (<see cref="MoneroDiagnostics.ReadCertificateAsync"/>). The names
/// come from the node and are cleaned like any outside text.</summary>
/// <param name="Fingerprint">The pin of the certificate.</param>
/// <param name="IssuedTo">The name the certificate was made for.</param>
/// <param name="IssuedBy">The name of whoever signed it; the same as <paramref name="IssuedTo"/> when it is self-signed.</param>
/// <param name="ValidUntil">The last day the certificate is valid, in UTC.</param>
/// <param name="Vouched">Whether a certificate authority this computer trusts vouches for the certificate and the
/// node's name.</param>
public sealed record NodeCertificate(string Fingerprint, string IssuedTo, string IssuedBy, DateTime ValidUntil, bool Vouched);
