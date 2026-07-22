using Cryptography.Algorithms.Signature;
using CryptographyTests.Algorithms.Signature.Base;

namespace CryptographyTests.Algorithms.Signature;

public class Ed448Tests : SignatureAlgorithmTestBase<Ed448>
{
    protected override string ExpectedIdentifier => "ED448";
}