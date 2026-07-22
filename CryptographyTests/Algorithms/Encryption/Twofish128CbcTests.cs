using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Twofish128CbcTests : CbcTestBase<Twofish128Cbc>
{
    protected override string ExpectedIdentifier => "TWOFISH-128-CBC";
    protected override int ExpectedKeySizeBits => 128;
    protected override int ExpectedIvSizeBytes => 16;
}