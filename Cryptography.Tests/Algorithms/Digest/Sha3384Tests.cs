using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class Sha3384Tests : DigestAlgorithmTests<Sha3384>
{
    protected override string ExpectedIdentifier => "SHA3-384";
    protected override int ExpectedHashSize => 48;

    [Theory]
    // NIST SHA-3 Vector: "abc"
    [InlineData("abc", "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25")]
    public void Compute_KnownVector_ShouldMatch(string input, string expectedHex)
    {
        var data = System.Text.Encoding.UTF8.GetBytes(input);
        var result = Algorithm.Compute(data);
        Assert.Equal(expectedHex, Convert.ToHexString(result).ToLowerInvariant());
    }
}