using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public sealed class Aes128Gmac : GmacAlgorithmBase
{
    public Aes128Gmac() : base("AES-128-GMAC", 16) { }
}
