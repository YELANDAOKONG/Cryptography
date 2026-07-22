using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class CShake256Tests : ShakeAlgorithmTestBase<CShake256>
{
    protected override string ExpectedIdentifier => "CSHAKE-256";
    protected override int DefaultLength => 64;
}