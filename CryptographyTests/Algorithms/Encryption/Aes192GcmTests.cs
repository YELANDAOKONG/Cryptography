using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Aes192GcmTests : GcmTestBase<Aes192Gcm>
{
    protected override string ExpectedIdentifier => "AES-192-GCM";
    protected override int ExpectedKeySizeBits => 192;
}