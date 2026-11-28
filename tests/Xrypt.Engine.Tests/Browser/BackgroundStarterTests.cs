using System.Reflection;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the Windows start through CreateProcessW, which may write into its command line and, without a
/// program name, searches for the program by parsing that command line.</summary>
public sealed class BackgroundStarterTests
{
    [Fact]
    public void WindowsStartUsesProgramNameAndWritableCommandLine()
    {
        MethodInfo create = typeof(BackgroundStarter).GetMethod("CreateProcessW", BindingFlags.Static | BindingFlags.NonPublic)!;
        ParameterInfo[] parameters = create.GetParameters();
        Assert.Equal(typeof(char[]), parameters[1].ParameterType); // a dedicated buffer rather than an immutable string
        Assert.Equal(NullabilityState.NotNull, new NullabilityInfoContext().Create(parameters[0]).WriteState); // the program is passed by name

        string exe = @"C:\Program Files\Xrypt\Xrypt.exe";
        char[] first = BackgroundStarter.WindowsCommandLine(exe);
        Assert.Equal("\"" + exe + "\"\0", new string(first));
        first[1] = 'X'; // as CreateProcessW is allowed to do
        Assert.Equal("\"" + exe + "\"\0", new string(BackgroundStarter.WindowsCommandLine(exe)));
    }

    [Fact]
    public void UnixStartOfANonExecutableFileReportsFailure()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // on Windows the result comes from CreateProcessW itself
        }

        string dir = Directory.CreateTempSubdirectory("xrt-launch-").FullName;
        try
        {
            // The shell backgrounds the program and exits 0 whatever exec does, so the exit code alone would read as "started".
            string file = Path.Combine(dir, "Xrypt");
            File.WriteAllText(file, "#!/bin/sh\nexit 0\n");
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Assert.False(BackgroundStarter.CanExecute(file));
            Assert.False(BackgroundStarter.Launch(file));

            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Assert.True(BackgroundStarter.CanExecute(file));
            Assert.False(BackgroundStarter.CanExecute(Path.Combine(dir, "missing")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
