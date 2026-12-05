using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

/// <summary>Computes a Poly1305 tag. A key must be used for at most one message.</summary>
public sealed class Poly1305 : FixedKeyMacAlgorithmBase
{
    public Poly1305() : base("POLY1305", 32, 16, static () => new Org.BouncyCastle.Crypto.Macs.Poly1305()) { }
}
