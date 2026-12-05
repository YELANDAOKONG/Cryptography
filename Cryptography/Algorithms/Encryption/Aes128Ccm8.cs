using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes128Ccm8 : AesCcmAlgorithmBase
{
    public Aes128Ccm8() : base("AES-128-CCM-8", 16, 12, 8) { }
}
