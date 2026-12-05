using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes192Ctr : AesCtrAlgorithmBase
{
    public Aes192Ctr() : base("AES-192-CTR", 24) { }
}
