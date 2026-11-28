using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Groups the test classes that start stand-in backends and register them in the process-wide live set. They run one
/// at a time, because a test that ends every tracked backend would otherwise end another test's child mid-run.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class LiveBackendsCollection
{
    public const string Name = "Live backends";
}
