using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class Sha512Tests : DigestAlgorithmTests<Sha512>
{
    protected override string ExpectedIdentifier => "SHA-512";
    protected override int ExpectedHashSize => 64;

    [Theory]
    // NIST Test Vector: "abc"
    [InlineData("abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")]
    public void Compute_KnownVector_ShouldMatch(string input, string expectedHex)
    {
        var data = System.Text.Encoding.UTF8.GetBytes(input);
        var result = Algorithm.Compute(data);
        Assert.Equal(expectedHex, Convert.ToHexString(result).ToLowerInvariant());
    }
}