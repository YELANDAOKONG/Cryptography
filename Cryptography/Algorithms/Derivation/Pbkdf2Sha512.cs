using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha512 : Pbkdf2Base
{
    // OWASP 2023 Recommendation: 210,000 iterations for SHA512
    public Pbkdf2Sha512() 
        : base("PBKDF2-HMAC/SHA-512", () => new Sha512Digest(), 210_000) { }
    
    public Pbkdf2Sha512(int iterations = 210_000) 
        : base("PBKDF2-HMAC/SHA-512", () => new Sha512Digest(), iterations) { }
}
