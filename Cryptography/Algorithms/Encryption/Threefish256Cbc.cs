using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Threefish256Cbc : CbcAlgorithmBase
{
    public override string Identifier() => "THREEFISH-256-CBC";

    protected override IBlockCipher CreateBlockCipher() => new ThreefishEngine(256);

    protected override int DefaultKeySizeBits => 256;

    // Threefish-256 has a 256-bit (32-byte) block size
    protected override int BlockSizeBytes => 32;
}