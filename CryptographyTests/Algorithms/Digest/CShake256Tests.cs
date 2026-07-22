using Cryptography.Algorithms.Digest;
using CryptographyTests.Algorithms.Digest.Base;

namespace CryptographyTests.Algorithms.Digest;

public class CShake256Tests : ShakeAlgorithmTestBase<CShake256>
{
    protected override string ExpectedIdentifier => "CSHAKE-256";
    protected override int DefaultLength => 64;
}