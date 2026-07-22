using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Twofish256Cbc : CbcAlgorithmBase
{
    public override string Identifier() => "TWOFISH-256-CBC";
    protected override IBlockCipher CreateBlockCipher() => new TwofishEngine();
    protected override int DefaultKeySizeBits => 256;
}