using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Threefish1024Cbc : CbcAlgorithmBase
{
    public override string Identifier() => "THREEFISH-1024-CBC";
    protected override IBlockCipher CreateBlockCipher() => new ThreefishEngine(1024);
    protected override int DefaultKeySizeBits => 1024;
    protected override int BlockSizeBytes => 128; // 1024 bits = 128 bytes
}