using Cryptography.Algorithms.Digest;
using System.Text;
using Cryptography.Tests.Algorithms.Digest.Base;

namespace Cryptography.Tests.Algorithms.Digest;

// Standard tests for Default Constructor (Empty customization)
public class CShake128Tests : ShakeAlgorithmTestBase<CShake128>
{
    protected override string ExpectedIdentifier => "CSHAKE-128";
    protected override int DefaultLength => 32;
}