using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Twofish192GcmTests : GcmTestBase<Twofish192Gcm>
{
    protected override string ExpectedIdentifier => "TWOFISH-192-GCM";
    protected override int ExpectedKeySizeBits => 192;
}