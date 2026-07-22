using Cryptography.Algorithms.Signature;
using CryptographyTests.Algorithms.Signature.Base;

namespace CryptographyTests.Algorithms.Signature;

public class Ed25519Tests : SignatureAlgorithmTestBase<Ed25519>
{
    protected override string ExpectedIdentifier => "ED25519";
}