using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes128Xts : AesXtsAlgorithmBase
{
    public Aes128Xts() : base("AES-128-XTS", 32) { }
}
