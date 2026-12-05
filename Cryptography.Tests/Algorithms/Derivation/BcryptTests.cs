using Cryptography.Algorithms.Derivation;

namespace Cryptography.Tests.Algorithms.Derivation;

public sealed class BcryptTests
{
    [Theory]
    [InlineData("a")]
    [InlineData("b")]
    [InlineData("y")]
    public void Verify_AcceptsKnownBcryptHash(string version)
    {
        var algorithm = new Bcrypt();
        var encodedHash = $"$2{version}$05$bvIG6Nmid91Mu9RcmmWZfO5HJIMCT8riNW0hEp8f6/FuA2/mHZFpe";

        Assert.True(algorithm.Verify("password", encodedHash));
        Assert.False(algorithm.Verify("wrong password", encodedHash));
        Assert.False(new Bcrypt(4).Verify("password", encodedHash));
    }

    [Fact]
    public void Hash_EnforcesLimitsAndUsesBcryptFormat()
    {
        var algorithm = new Bcrypt();
        var hash = algorithm.Hash("密码", new byte[16], 4);

        Assert.StartsWith("$2b$04$", hash, StringComparison.Ordinal);
        Assert.True(algorithm.Verify("密码", hash));
        Assert.False(algorithm.Verify("密码", hash[..59] + "!"));
        Assert.Throws<ArgumentException>(() => algorithm.Hash(new string('é', 37), new byte[16], 4));
        var lowCost = new Bcrypt(4);
        Assert.True(lowCost.Verify("密码", lowCost.Hash("密码")));
        Assert.Throws<ArgumentOutOfRangeException>(() => lowCost.Hash("密码", 5));
    }
}
