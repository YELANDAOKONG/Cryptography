using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public sealed class FnDsa512Tests : SignatureAlgorithmTestBase<FnDsa512>
{
    protected override string ExpectedIdentifier => "FN-DSA-512";

    [Fact]
    public void Sign_WithFnDsa1024PrivateKey_ShouldRejectParameterMismatch()
    {
        var otherAlgorithm = new FnDsa1024();
        var (_, privateKey) = otherAlgorithm.GenerateKeyPair();

        Assert.Throws<ArgumentException>(() => Algorithm.Sign([1, 2, 3], privateKey));
    }
}
