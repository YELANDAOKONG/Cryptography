namespace Cryptography.Tests.Algorithms.Signature.Base;

public sealed class HeavyTheoryAttribute : TheoryAttribute
{
    public HeavyTheoryAttribute()
    {
        var includeHeavyTests = Environment.GetEnvironmentVariable(
            "CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY");
        if (includeHeavyTests != "1")
        {
            Skip = "Set CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY=1 to run computationally intensive cryptography tests.";
        }
    }
}
