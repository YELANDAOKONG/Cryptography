using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Aes256Cbc : CbcAlgorithmBase
{
    public override string Identifier() => "AES-256-CBC";
    protected override IBlockCipher CreateBlockCipher() => new AesEngine();
    protected override int DefaultKeySizeBits => 256;
}