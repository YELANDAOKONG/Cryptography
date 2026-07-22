using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Twofish128Cbc : CbcAlgorithmBase
{
    public override string Identifier() => "TWOFISH-128-CBC";
    protected override IBlockCipher CreateBlockCipher() => new TwofishEngine();
    protected override int DefaultKeySizeBits => 128;
}