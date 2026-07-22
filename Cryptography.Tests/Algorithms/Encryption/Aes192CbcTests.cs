using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Aes192CbcTests : CbcTestBase<Aes192Cbc>
{
    protected override string ExpectedIdentifier => "AES-192-CBC";
    protected override int ExpectedKeySizeBits => 192;
    protected override int ExpectedIvSizeBytes => 16;
}