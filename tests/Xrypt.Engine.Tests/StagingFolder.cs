using Xrypt.Engine.Provisioning;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Places for the tests that install a program and run the product's checks on it. The product refuses a program that
/// another account can change (<see cref="ReleaseVerifier.UnsafeLocationReason"/>), and the system temp folder is such a
/// place on some Windows computers, where an app container may write under AppData\Local. So the tests stage under the
/// test output folder. A checkout can itself be open to others (one made at the top of a drive takes its access list
/// from the drive), and then the temp folder, or failing that the profile folder, stands in.
/// </summary>
internal static class StagingFolder
{
    private static readonly Lazy<string> Parent = new(ChooseParent);

    /// <summary>Returns a path for a folder that does not exist yet, named <paramref name="prefix"/> and a random
    /// suffix, in a place the product accepts.</summary>
    public static string NewPath(string prefix) => Path.Combine(Parent.Value, prefix + Guid.NewGuid().ToString("N")[..12]);

    /// <summary>Returns a new empty folder at such a path, for this account only.</summary>
    public static string Create(string prefix) => CreatePrivate(NewPath(prefix));

    private static string CreatePrivate(string path) => (OperatingSystem.IsWindows()
        ? Directory.CreateDirectory(path)
        : Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute)).FullName;

    private static string ChooseParent()
    {
        var refused = new List<string>();
        foreach (string parent in new[]
                 {
                     AppContext.BaseDirectory,
                     Path.GetTempPath(),
                     Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                 })
        {
            string probe = CreatePrivate(Path.Combine(parent, "xrt-probe-" + Guid.NewGuid().ToString("N")[..12]));
            try
            {
                string file = Path.Combine(probe, "probe");
                File.WriteAllText(file, string.Empty);
                if (ReleaseVerifier.UnsafeLocationReason(file) is not { } reason)
                {
                    return parent;
                }

                refused.Add($"{parent}: {reason}");
            }
            finally
            {
                Directory.Delete(probe, recursive: true);
            }
        }

        throw new InvalidOperationException(
            "No folder to install test programs into: each one can be changed by other accounts.\n" + string.Join("\n", refused));
    }
}
