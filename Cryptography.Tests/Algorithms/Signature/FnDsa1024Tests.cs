using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public sealed class FnDsa1024Tests : SignatureAlgorithmTestBase<FnDsa1024>
{
    protected override string ExpectedIdentifier => "FN-DSA-1024";
}
