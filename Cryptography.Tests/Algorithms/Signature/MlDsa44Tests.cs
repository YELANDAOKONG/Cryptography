using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class MlDsa44Tests : SignatureAlgorithmTestBase<MlDsa44>
{
    protected override string ExpectedIdentifier => "ML-DSA-44";
}

public class HashMlDsa44Tests : SignatureAlgorithmTestBase<HashMlDsa44>
{
    protected override string ExpectedIdentifier => "HASHML-DSA-44";
}
