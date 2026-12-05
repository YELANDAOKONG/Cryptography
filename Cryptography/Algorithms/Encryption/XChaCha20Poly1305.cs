using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto.Modes;

namespace Cryptography.Algorithms.Encryption;

public sealed class XChaCha20Poly1305 : BufferedAeadAlgorithmBase
{
    public XChaCha20Poly1305() : base("XCHACHA20-POLY1305", 32, 24, 16) { }

    protected override IAeadCipher CreateCipher() => new Org.BouncyCastle.Crypto.Modes.XChaCha20Poly1305();
}
