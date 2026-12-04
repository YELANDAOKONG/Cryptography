using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class ScryptTests : SaltedDerivationAlgorithmTests<Scrypt>
{
    protected override string ExpectedIdentifier => "SCRYPT";

    [Theory]
    [InlineData(1, 1, 1, "n")]
    [InlineData(3, 1, 1, "n")]
    [InlineData(2, 0, 1, "r")]
    [InlineData(2, 1, 0, "p")]
    public void Constructor_InvalidCostParameters_ShouldThrow(int n, int r, int p, string parameterName)
    {
        Assert.Throws<ArgumentOutOfRangeException>(parameterName, () => new Scrypt(n, r, p));
    }
}
