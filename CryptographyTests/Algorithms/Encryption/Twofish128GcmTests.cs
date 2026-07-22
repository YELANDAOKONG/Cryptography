using Cryptography.Algorithms.Encryption;
using CryptographyTests.Algorithms.Encryption.Base;

namespace CryptographyTests.Algorithms.Encryption;

public class Twofish128GcmTests : GcmTestBase<Twofish128Gcm>
{
    protected override string ExpectedIdentifier => "TWOFISH-128-GCM";
    protected override int ExpectedKeySizeBits => 128;
}