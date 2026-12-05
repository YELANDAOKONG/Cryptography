using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes128Ctr : AesCtrAlgorithmBase
{
    public Aes128Ctr() : base("AES-128-CTR", 16) { }
}
