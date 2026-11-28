using Xunit;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>
/// Groups the test classes that set the process-wide <see cref="Engine.Provisioning.ReleaseVerifier.Policy"/>, as the
/// app does at start. They run alone, so no concurrent test sees a policy it did not set.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class PinPolicyCollection
{
    public const string Name = "ReleaseVerifier.Policy";
}
