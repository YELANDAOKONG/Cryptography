using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class Ed25519Tests : SignatureAlgorithmTestBase<Ed25519>
{
    protected override string ExpectedIdentifier => "ED25519";
}