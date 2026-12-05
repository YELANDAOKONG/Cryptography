using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes192Ccm : AesCcmAlgorithmBase
{
    public Aes192Ccm() : this(12, 16) { }

    public Aes192Ccm(int nonceSizeBytes, int tagSizeBytes)
        : base("AES-192-CCM", 24, nonceSizeBytes, tagSizeBytes) { }
}
