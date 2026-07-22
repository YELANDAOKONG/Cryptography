using Cryptography.Algorithms.Encryption.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;

namespace Cryptography.Algorithms.Encryption;

public class Threefish512Cbc : CbcAlgorithmBase
{
    public override string Identifier() => "THREEFISH-512-CBC";

    protected override IBlockCipher CreateBlockCipher() => new ThreefishEngine(512);

    protected override int DefaultKeySizeBits => 512;

    // Threefish-512 has a 512-bit (64-byte) block size
    protected override int BlockSizeBytes => 64;
}