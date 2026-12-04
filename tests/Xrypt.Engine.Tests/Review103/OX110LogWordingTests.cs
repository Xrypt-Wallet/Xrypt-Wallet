using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX1-10: the log records no send events, so no log line names a payment, even one written only when a step
/// fails; and the fatal handler writes only the exception type to stderr, which a desktop session may keep.</summary>
public class OX110LogWordingTests
{
    private static string Root()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return dir;
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    [Fact]
    public void NoLogLineNamesAPayment()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Root(), "src"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            {
                continue;
            }

            foreach (string line in File.ReadAllLines(file))
            {
                bool logs = line.Contains("Log.Warn", StringComparison.Ordinal) || line.Contains("Log.Error", StringComparison.Ordinal)
                            || line.Contains("Log.Info", StringComparison.Ordinal);
                // A payment request (a monero: link) arriving is not a payment made.
                string words = line.Replace("payment request", string.Empty, StringComparison.OrdinalIgnoreCase);
                Assert.False(logs && words.Contains("payment", StringComparison.OrdinalIgnoreCase),
                    $"{Path.GetFileName(file)} logs a payment: {line.Trim()}");
            }
        }
    }

    [Fact]
    public void FatalHandlerWritesOnlyTheTypeToStderr()
    {
        string program = File.ReadAllText(Path.Combine(Root(), "src", "Xrypt.App", "Program.cs"));
        Assert.Contains("Console.Error.WriteLine($\"Xrypt stopped with an error: {ex.GetType().Name}\");", program, StringComparison.Ordinal);
        Assert.DoesNotContain("ex.Message", program, StringComparison.Ordinal);
    }
}
