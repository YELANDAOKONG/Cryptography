using Cryptography.Algorithms.Signature;
using CryptographyTests.Algorithms.Signature.Base;

namespace CryptographyTests.Algorithms.Signature;

public class MlDsa87Tests : SignatureAlgorithmTestBase<MlDsa87>
{
    protected override string ExpectedIdentifier => "ML-DSA-87";
}

public class HashMlDsa87Tests : SignatureAlgorithmTestBase<HashMlDsa87>
{
    protected override string ExpectedIdentifier => "HASHML-DSA-87";
}