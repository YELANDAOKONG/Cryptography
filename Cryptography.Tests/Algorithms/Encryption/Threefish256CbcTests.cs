using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Threefish256CbcTests : CbcTestBase<Threefish256Cbc>
{
    protected override string ExpectedIdentifier => "THREEFISH-256-CBC";
    protected override int ExpectedKeySizeBits => 256;
    protected override int ExpectedIvSizeBytes => 32; // 256 bits
}