using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Threefish1024CbcTests : CbcTestBase<Threefish1024Cbc>
{
    protected override string ExpectedIdentifier => "THREEFISH-1024-CBC";
    protected override int ExpectedKeySizeBits => 1024;
    protected override int ExpectedIvSizeBytes => 128; // 1024 bits
}