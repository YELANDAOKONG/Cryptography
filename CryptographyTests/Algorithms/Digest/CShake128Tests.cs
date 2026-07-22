using Cryptography.Algorithms.Digest;
using CryptographyTests.Algorithms.Digest.Base;
using System.Text;

namespace CryptographyTests.Algorithms.Digest;

// Standard tests for Default Constructor (Empty customization)
public class CShake128Tests : ShakeAlgorithmTestBase<CShake128>
{
    protected override string ExpectedIdentifier => "CSHAKE-128";
    protected override int DefaultLength => 32;
}