using System.Text.Json.Nodes;

namespace Xrypt.Engine.Logging;

/// <summary>
/// Blanks the values of known secret fields in a JSON body so that RPC requests and replies can appear in log
/// lines and error text. Without it, a wallet-rpc error that echoes its request would carry the 25-word seed and
/// the seed offset to disk and to the screen.
///
/// The JSON is parsed and walked, so field order and spacing do not matter. Text that is not JSON (an HTML
/// error page) holds none of these values and is returned as it came, which keeps it useful for diagnosis. Text
/// that fails to parse but begins like JSON (a truncated or garbled body), or that quotes a secret field name,
/// is replaced as a whole, since a body that cannot be walked cannot be blanked field by field.
/// </summary>
public static class LogScrubber
{
    private const string Mask = "***";
    private const string WholeBodyMask = "(redacted)";

    /// <summary>
    /// The field names whose values are secret in wallet-rpc traffic and in the app's own models: the seed and its
    /// offset, wallet passwords, raw keys and signed transaction data. Compared without regard to case.
    /// </summary>
    private static readonly HashSet<string> SensitiveFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "seed", "seed_offset", "password", "key", "spend_key", "view_key", "tx_key", "mnemonic",
        "spendkey", "viewkey", "tx_key_list",
        // The camelCase names of the app's models (WalletCredentials). The comparison ignores case, so these
        // also cover PascalCase, which the snake_case wallet-rpc names do not.
        "seedOffset", "ephemeralWalletPassword", "txKey", "txKeyList", "txMetadata", "txMetadataList",
        "txBlob", "txBlobList", "mnemonicSeed",
        // Signed transaction blobs. Whoever holds one can broadcast it, and they are large. sweep_all answers
        // with the *_list forms.
        "tx_metadata", "hex", "tx_blob", "tx_metadata_list", "tx_blob_list",
        "signed_txset", "unsigned_txset", "multisig_txset", "multisig_info",
        // Offline signing: outputs, key images with their signatures, and a set handed over for broadcast. A key image
        // names one coin and shows when it is spent.
        "outputs_data_hex", "tx_data_hex", "key_image", "key_images", "signed_key_images", "signature",
        "spent_key_images", "spent_key_images_list", "tx_raw_list",
    };

    public static string Redact(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return json ?? string.Empty;
        }

        JsonNode? root;
        try
        {
            root = JsonNode.Parse(json);
        }
        catch
        {
            // An error page passes through. A body that only begins like JSON could still hold a secret.
            return StartsLikeJson(json) || QuotesSensitiveField(json) ? WholeBodyMask : json;
        }

        if (root is null)
        {
            return json;
        }

        try
        {
            BlankSecrets(root);
            return root.ToJsonString();
        }
        catch
        {
            // A walk or serialization that fails reveals nothing.
            return WholeBodyMask;
        }
    }

    private static bool StartsLikeJson(string text)
    {
        string start = text.TrimStart();
        return start.StartsWith('{') || start.StartsWith('[');
    }

    /// <summary>Returns true when a sensitive field name appears in quotes and is followed by a colon.</summary>
    private static bool QuotesSensitiveField(string text)
    {
        foreach (string field in SensitiveFields)
        {
            string quoted = "\"" + field + "\"";
            for (int at = text.IndexOf(quoted, StringComparison.OrdinalIgnoreCase); at >= 0;
                 at = text.IndexOf(quoted, at + 1, StringComparison.OrdinalIgnoreCase))
            {
                if (text.AsSpan(at + quoted.Length).TrimStart().StartsWith(":", StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void BlankSecrets(JsonNode node)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (KeyValuePair<string, JsonNode?> member in obj.ToList())
                {
                    if (SensitiveFields.Contains(member.Key))
                    {
                        obj[member.Key] = Mask;
                    }
                    else if (member.Value is not null)
                    {
                        BlankSecrets(member.Value);
                    }
                }

                break;

            case JsonArray arr:
                foreach (JsonNode? item in arr)
                {
                    if (item is not null)
                    {
                        BlankSecrets(item);
                    }
                }

                break;
        }
    }
}
