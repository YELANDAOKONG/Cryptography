using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes256Ctr : AesCtrAlgorithmBase
{
    public Aes256Ctr() : base("AES-256-CTR", 32) { }
}
