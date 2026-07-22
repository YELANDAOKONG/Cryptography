using Cryptography.Algorithms.Digest;
using CryptographyTests.Algorithms.Digest.Base;

namespace CryptographyTests.Algorithms.Digest;

public class Shake128Tests : ShakeAlgorithmTestBase<Shake128>
{
    protected override string ExpectedIdentifier => "SHAKE-128";
    protected override int DefaultLength => 32; // 256 bits
}