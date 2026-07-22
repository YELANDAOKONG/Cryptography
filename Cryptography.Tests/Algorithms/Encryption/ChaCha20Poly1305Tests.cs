using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class ChaCha20Poly1305Tests : GcmTestBase<ChaCha20Poly1305>
{
    protected override string ExpectedIdentifier => "CHACHA20-POLY1305";

    protected override int ExpectedKeySizeBits => 256;
}
