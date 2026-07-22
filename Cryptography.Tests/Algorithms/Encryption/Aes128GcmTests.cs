using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Aes128GcmTests : GcmTestBase<Aes128Gcm>
{
    protected override string ExpectedIdentifier => "AES-128-GCM";
    protected override int ExpectedKeySizeBits => 128;
}