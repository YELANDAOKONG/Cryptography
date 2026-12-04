using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Pbkdf2Sha256Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha256>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA-256";

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Constructor_NonPositiveIterations_ShouldThrow(int iterations)
    {
        Assert.Throws<ArgumentOutOfRangeException>(nameof(iterations), () => new Pbkdf2Sha256(iterations));
    }
}
