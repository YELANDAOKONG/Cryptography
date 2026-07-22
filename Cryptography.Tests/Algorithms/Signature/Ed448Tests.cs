using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class Ed448Tests : SignatureAlgorithmTestBase<Ed448>
{
    protected override string ExpectedIdentifier => "ED448";
}