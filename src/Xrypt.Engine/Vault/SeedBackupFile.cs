using System.Globalization;
using System.Security.Cryptography;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Suggests the file name for a seed backup in the save dialog. The real wallet and the decoy share a
/// single naming scheme, so a leftover name on disk or in a recent-files list reveals neither which backup is
/// which nor that a decoy exists.
/// </summary>
public static class SeedBackupFile
{
    /// <summary>
    /// Returns <c>wallet-backup-&lt;yyyyMMdd&gt;-&lt;6 random digits&gt;.txt</c>. The random digits keep two
    /// backups saved on one day (the real one and the decoy) from receiving the same suggestion.
    /// </summary>
    public static string SuggestedName(DateTime now) => Stem(now) + ".txt";

    /// <summary>Returns the name for an encrypted backup (<see cref="EncryptedSeedBackup"/>): the same scheme as
    /// <see cref="SuggestedName"/>, ending in <c>.enc</c>.</summary>
    public static string SuggestedEncryptedName(DateTime now) => Stem(now) + ".enc";

    private static string Stem(DateTime now) =>
        "wallet-backup-" +
        now.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + "-" +
        RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
}
