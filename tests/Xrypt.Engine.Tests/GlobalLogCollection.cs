using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Groups the test classes that point the process-wide <see cref="Engine.Logging.Log"/> at a folder of their own and
/// then read it. They run alone, so neither takes the other's lines.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class GlobalLogCollection
{
    public const string Name = "Log";
}
