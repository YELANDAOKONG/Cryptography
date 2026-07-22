using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Twofish192GcmTests : GcmTestBase<Twofish192Gcm>
{
    protected override string ExpectedIdentifier => "TWOFISH-192-GCM";
    protected override int ExpectedKeySizeBits => 192;
}