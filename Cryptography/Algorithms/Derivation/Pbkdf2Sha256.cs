using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha256 : Pbkdf2Base
{
    // OWASP 2023 Recommendation: 600,000 iterations for SHA256
    public Pbkdf2Sha256() 
        : base("PBKDF2-HMAC/SHA-256", () => new Sha256Digest(), 600_000) { }
    
    public Pbkdf2Sha256(int iterations = 600_000) 
        : base("PBKDF2-HMAC/SHA-256", () => new Sha256Digest(), iterations) { }
}
