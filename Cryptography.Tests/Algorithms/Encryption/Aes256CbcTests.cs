using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Aes256CbcTests : CbcTestBase<Aes256Cbc>
{
    protected override string ExpectedIdentifier => "AES-256-CBC";
    protected override int ExpectedKeySizeBits => 256;
    protected override int ExpectedIvSizeBytes => 16;
}