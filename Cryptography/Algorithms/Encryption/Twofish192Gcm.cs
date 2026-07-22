using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Twofish192Gcm : GcmAlgorithmBase
{
    public override string Identifier() => "TWOFISH-192-GCM";
    protected override IBlockCipher CreateBlockCipher() => new TwofishEngine();
    protected override int DefaultKeySizeBits => 192;
}