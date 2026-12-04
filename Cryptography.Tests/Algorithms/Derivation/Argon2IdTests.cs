using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Argon2IdTests : SaltedDerivationAlgorithmTests<Argon2Id>
{
    protected override string ExpectedIdentifier => "ARGON2ID";

    [Theory]
    [InlineData(0, 8, 1, "iterations")]
    [InlineData(1, 7, 1, "memoryKb")]
    [InlineData(1, 8, 0, "parallelism")]
    public void Constructor_InvalidCostParameters_ShouldThrow(
        int iterations, int memoryKb, int parallelism, string parameterName)
    {
        Assert.Throws<ArgumentOutOfRangeException>(parameterName, () => new Argon2Id(iterations, memoryKb, parallelism));
    }

    [Fact]
    public void Salt_ShorterThanEightBytes_ShouldThrow()
    {
        var password = "password"u8.ToArray();

        Assert.Throws<ArgumentOutOfRangeException>("length", () => Algorithm.GenerateSalt(7));
        Assert.Throws<ArgumentException>("salt", () => Algorithm.DeriveKey(password, new byte[7], 32));
    }
}
