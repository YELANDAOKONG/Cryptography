using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Aes128CbcTests : CbcTestBase<Aes128Cbc>
{
    protected override string ExpectedIdentifier => "AES-128-CBC";
    protected override int ExpectedKeySizeBits => 128;
    protected override int ExpectedIvSizeBytes => 16;
}