using Cryptography.Algorithms.Digest;
using CryptographyTests.Algorithms.Digest.Base;

namespace CryptographyTests.Algorithms.Digest;

public class Shake256Tests : ShakeAlgorithmTestBase<Shake256>
{
    protected override string ExpectedIdentifier => "SHAKE-256";
    protected override int DefaultLength => 64; // 512 bits
}