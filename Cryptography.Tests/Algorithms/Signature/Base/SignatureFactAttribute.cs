using System.Runtime.CompilerServices;

namespace Cryptography.Tests.Algorithms.Signature.Base;

// Use one attribute type so xUnit discovers the override as a single test.
public sealed class SignatureFactAttribute : FactAttribute
{
    public SignatureFactAttribute(
        bool isHeavy = false,
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (isHeavy && Environment.GetEnvironmentVariable("CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY") != "1")
        {
            Skip = "Set CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY=1 to run computationally intensive cryptography tests.";
        }
    }
}
