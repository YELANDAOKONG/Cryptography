using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public sealed class Aes192Gmac : GmacAlgorithmBase
{
    public Aes192Gmac() : base("AES-192-GMAC", 24) { }
}
