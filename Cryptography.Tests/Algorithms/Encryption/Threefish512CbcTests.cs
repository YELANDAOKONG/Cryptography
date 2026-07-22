using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Threefish512CbcTests : CbcTestBase<Threefish512Cbc>
{
    protected override string ExpectedIdentifier => "THREEFISH-512-CBC";
    protected override int ExpectedKeySizeBits => 512;
    protected override int ExpectedIvSizeBytes => 64; // 512 bits
}