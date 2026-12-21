using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>M1-04: a seal pool whose pages the system refuses to lock still works, and the refusal is written to the
/// log instead of passing unnoticed.</summary>
[Collection(GlobalLogCollection.Name)]
public class M104SealPoolLockTests
{
    [Fact]
    public void RefusedPageLockIsLoggedAndTheSealStillWorks()
    {
        string logs = Directory.CreateTempSubdirectory("xrt-m104-").FullName;
        Log.Initialize(logs);
        // Any earlier vault under a small memlock limit has already had this line, which is written once per run.
        Log.ForgetOnceForTesting("seal-pool-pageable");
        RamSeal.LockForTesting.Value = _ => false; // what a small memlock limit, or Windows' default working set, does
        try
        {
            using var seal = new RamSeal();
            Assert.False(seal.PagesLocked);
            byte[] sealedKey = seal.Seal([1, 2, 3]);
            using PinnedSecret back = seal.Unseal(sealedKey);
            Assert.Equal(new byte[] { 1, 2, 3 }, back.ToArray());

            string log = File.ReadAllText(Path.Combine(logs, "xrypt.log"));
            Assert.Contains("The seal pool could not be locked in RAM", log, StringComparison.Ordinal);
        }
        finally
        {
            RamSeal.LockForTesting.Value = null;
            try
            {
                Directory.Delete(logs, recursive: true);
            }
            catch (IOException)
            {
                // A temporary folder left behind is harmless.
            }
        }
    }
}
