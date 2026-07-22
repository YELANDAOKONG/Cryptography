using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Twofish256GcmTests : GcmTestBase<Twofish256Gcm>
{
    protected override string ExpectedIdentifier => "TWOFISH-256-GCM";
    protected override int ExpectedKeySizeBits => 256;
}