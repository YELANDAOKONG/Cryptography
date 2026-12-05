using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;

namespace Cryptography.Algorithms.Encryption.Base;

public abstract class AesCcmAlgorithmBase : BufferedAeadAlgorithmBase
{
    protected AesCcmAlgorithmBase(string identifier, int keySizeBytes, int nonceSizeBytes, int tagSizeBytes)
        : base(identifier, keySizeBytes, nonceSizeBytes, tagSizeBytes)
    {
        if (nonceSizeBytes is < 7 or > 13)
        {
            throw new ArgumentOutOfRangeException(nameof(nonceSizeBytes), "The nonce must be 7 to 13 bytes.");
        }

        if (tagSizeBytes is < 4 or > 16 || tagSizeBytes % 2 != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tagSizeBytes), "The tag must be 4 to 16 bytes in steps of two.");
        }
    }

    public override int MaximumMessageSizeBytes => NonceSizeBytes >= 12
        ? (1 << (8 * (15 - NonceSizeBytes))) - 1
        : base.MaximumMessageSizeBytes;

    protected override IAeadCipher CreateCipher() => new CcmBlockCipher(AesUtilities.CreateEngine());
}
