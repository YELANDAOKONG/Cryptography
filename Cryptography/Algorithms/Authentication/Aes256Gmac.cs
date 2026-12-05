using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public sealed class Aes256Gmac : GmacAlgorithmBase
{
    public Aes256Gmac() : base("AES-256-GMAC", 32) { }
}
