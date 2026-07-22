using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class Sha3256Tests : DigestAlgorithmTests<Sha3256>
{
    protected override string ExpectedIdentifier => "SHA3-256";
    protected override int ExpectedHashSize => 32;

    [Theory]
    // NIST SHA-3 Vector: "abc"
    [InlineData("abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")]
    // Empty string
    [InlineData("", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")]
    public void Compute_KnownVector_ShouldMatch(string input, string expectedHex)
    {
        var data = System.Text.Encoding.UTF8.GetBytes(input);
        var result = Algorithm.Compute(data);
        Assert.Equal(expectedHex, Convert.ToHexString(result).ToLowerInvariant());
    }
}