using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Aes256GcmTests : GcmTestBase<Aes256Gcm>
{
    protected override string ExpectedIdentifier => "AES-256-GCM";
    protected override int ExpectedKeySizeBits => 256;
}