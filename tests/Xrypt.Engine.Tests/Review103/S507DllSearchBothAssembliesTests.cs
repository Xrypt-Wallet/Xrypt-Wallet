using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S5-07: every Xrypt project that calls into a native library keeps the system-folder-only search for its
/// own imports. The App assembly is not referenced by this test project, so its source is checked; until now only the
/// screen checks, which dotnet test does not run, looked at it.</summary>
public partial class S507DllSearchBothAssembliesTests
{
    [GeneratedRegex(@"\[\s*(?:DllImport|LibraryImport)\s*\(")]
    private static partial Regex NativeImport();

    [GeneratedRegex(@"\[\s*assembly\s*:\s*DefaultDllImportSearchPaths\s*\(\s*DllImportSearchPath\.System32\s*\)\s*\]")]
    private static partial Regex System32Only();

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
    public void EveryProjectWithNativeImportsSearchesTheSystemFolderOnly()
    {
        var checkedProjects = new List<string>();
        foreach (string project in Directory.EnumerateFiles(Path.Combine(Root(), "src"), "*.csproj", SearchOption.AllDirectories))
        {
            string folder = Path.GetDirectoryName(project)!;
            string[] sources = Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories)
                .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                    && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                .ToArray();
            if (!sources.Any(f => NativeImport().IsMatch(File.ReadAllText(f))))
            {
                continue;
            }

            Assert.True(sources.Any(f => System32Only().IsMatch(File.ReadAllText(f))), Path.GetFileName(project) + " has native imports but no system-folder-only search.");
            checkedProjects.Add(Path.GetFileNameWithoutExtension(project));
        }

        Assert.Contains("Xrypt.Engine", checkedProjects);
        Assert.Contains("Xrypt.App", checkedProjects);
    }
}
