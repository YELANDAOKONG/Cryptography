using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes128GcmSiv : BufferedAeadAlgorithmBase
{
    public Aes128GcmSiv() : base("AES-128-GCM-SIV", 16, 12, 16) { }

    protected override IAeadCipher CreateCipher() => new GcmSivBlockCipher(AesUtilities.CreateEngine());
}
