using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class Sha3512Tests : DigestAlgorithmTests<Sha3512>
{
    protected override string ExpectedIdentifier => "SHA3-512";
    protected override int ExpectedHashSize => 64;

    [Theory]
    // NIST SHA-3 Vector: "abc"
    [InlineData("abc", "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")]
    public void Compute_KnownVector_ShouldMatch(string input, string expectedHex)
    {
        var data = System.Text.Encoding.UTF8.GetBytes(input);
        var result = Algorithm.Compute(data);
        Assert.Equal(expectedHex, Convert.ToHexString(result).ToLowerInvariant());
    }
}