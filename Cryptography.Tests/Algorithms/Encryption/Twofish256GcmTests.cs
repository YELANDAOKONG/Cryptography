using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Twofish256GcmTests : GcmTestBase<Twofish256Gcm>
{
    protected override string ExpectedIdentifier => "TWOFISH-256-GCM";
    protected override int ExpectedKeySizeBits => 256;
}