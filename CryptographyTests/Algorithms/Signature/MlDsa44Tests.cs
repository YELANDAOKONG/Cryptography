using Cryptography.Algorithms.Signature;
using CryptographyTests.Algorithms.Signature.Base;

namespace CryptographyTests.Algorithms.Signature;

public class MlDsa44Tests : SignatureAlgorithmTestBase<MlDsa44>
{
    protected override string ExpectedIdentifier => "ML-DSA-44";
}

public class HashMlDsa44Tests : SignatureAlgorithmTestBase<HashMlDsa44>
{
    protected override string ExpectedIdentifier => "HASHML-DSA-44";
}
