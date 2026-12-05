using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes256Ccm : AesCcmAlgorithmBase
{
    public Aes256Ccm() : this(12, 16) { }

    public Aes256Ccm(int nonceSizeBytes, int tagSizeBytes)
        : base("AES-256-CCM", 32, nonceSizeBytes, tagSizeBytes) { }
}
