using Cryptography.Algorithms.Encryption.Base;

namespace Cryptography.Algorithms.Encryption;

public sealed class Aes256Xts : AesXtsAlgorithmBase
{
    public Aes256Xts() : base("AES-256-XTS", 64) { }
}
