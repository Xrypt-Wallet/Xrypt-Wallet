using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>B-16: PUBLIC-API.md names every member of CompanionRequest and every request type, so the document cannot
/// fall behind the protocol again unnoticed.</summary>
public class B16PublicApiCompanionRequestTests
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
    public void TheDocumentNamesEveryMemberAndRequestType()
    {
        string doc = File.ReadAllText(Path.Combine(Root(), "PUBLIC-API.md"));
        string[] members = typeof(CompanionRequest).GetConstructors().Single().GetParameters().Select(p => p.Name!).ToArray();
        Assert.Contains("`CompanionRequest(" + string.Join(", ", members) + ")`", doc, StringComparison.Ordinal);
        foreach (string type in Enum.GetNames<CompanionRequestType>())
        {
            Assert.Contains("`" + type + "`", doc, StringComparison.Ordinal);
        }
    }
}
