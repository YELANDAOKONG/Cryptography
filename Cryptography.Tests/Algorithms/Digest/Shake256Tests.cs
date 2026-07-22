using Cryptography.Algorithms.Digest;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

public class Shake256Tests : ShakeAlgorithmTestBase<Shake256>
{
    protected override string ExpectedIdentifier => "SHAKE-256";
    protected override int DefaultLength => 64; // 512 bits
}