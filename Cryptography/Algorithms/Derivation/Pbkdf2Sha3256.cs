using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha3256 : Pbkdf2Base
{
    public Pbkdf2Sha3256() 
        : base("PBKDF2-HMAC/SHA3-256", () => new Sha3Digest(256), 600_000) { }
    
    public Pbkdf2Sha3256(int iterations = 600_000) 
        : base("PBKDF2-HMAC/SHA3-256", () => new Sha3Digest(256), iterations) { }
}
