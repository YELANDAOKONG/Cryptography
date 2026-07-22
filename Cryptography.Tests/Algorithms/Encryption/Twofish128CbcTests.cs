using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Twofish128CbcTests : CbcTestBase<Twofish128Cbc>
{
    protected override string ExpectedIdentifier => "TWOFISH-128-CBC";
    protected override int ExpectedKeySizeBits => 128;
    protected override int ExpectedIvSizeBytes => 16;
}