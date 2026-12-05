using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes128Ccm : AesCcmAlgorithmBase
{
    public Aes128Ccm() : this(12, 16) { }

    public Aes128Ccm(int nonceSizeBytes, int tagSizeBytes)
        : base("AES-128-CCM", 16, nonceSizeBytes, tagSizeBytes) { }
}
