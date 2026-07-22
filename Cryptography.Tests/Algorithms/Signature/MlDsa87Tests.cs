using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class MlDsa87Tests : SignatureAlgorithmTestBase<MlDsa87>
{
    protected override string ExpectedIdentifier => "ML-DSA-87";
}

public class HashMlDsa87Tests : SignatureAlgorithmTestBase<HashMlDsa87>
{
    protected override string ExpectedIdentifier => "HASHML-DSA-87";
}