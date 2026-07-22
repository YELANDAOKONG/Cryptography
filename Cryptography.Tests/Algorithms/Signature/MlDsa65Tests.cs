using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class MlDsa65Tests : SignatureAlgorithmTestBase<MlDsa65>
{
    protected override string ExpectedIdentifier => "ML-DSA-65";
}

public class HashMlDsa65Tests : SignatureAlgorithmTestBase<HashMlDsa65>
{
    protected override string ExpectedIdentifier => "HASHML-DSA-65";
}
