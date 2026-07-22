using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class Sha256Tests : DigestAlgorithmTests<Sha256>
{
    protected override string ExpectedIdentifier => "SHA-256";
    protected override int ExpectedHashSize => 32;

    [Theory]
    // NIST Test Vector: "abc"
    [InlineData("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    // Empty string
    [InlineData("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]
    public void Compute_KnownVector_ShouldMatch(string input, string expectedHex)
    {
        var data = System.Text.Encoding.UTF8.GetBytes(input);
        var result = Algorithm.Compute(data);
        Assert.Equal(expectedHex, Convert.ToHexString(result).ToLowerInvariant());
    }
}