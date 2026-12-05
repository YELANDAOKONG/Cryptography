using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes256GcmSiv : BufferedAeadAlgorithmBase
{
    public Aes256GcmSiv() : base("AES-256-GCM-SIV", 32, 12, 16) { }

    protected override IAeadCipher CreateCipher() => new GcmSivBlockCipher(AesUtilities.CreateEngine());
}
