using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Aes256CbcTests : CbcTestBase<Aes256Cbc>
{
    protected override string ExpectedIdentifier => "AES-256-CBC";
    protected override int ExpectedKeySizeBits => 256;
    protected override int ExpectedIvSizeBytes => 16;
}