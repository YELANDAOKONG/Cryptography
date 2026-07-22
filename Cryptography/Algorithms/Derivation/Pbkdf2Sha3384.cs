using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha3384 : Pbkdf2Base
{
    public Pbkdf2Sha3384() 
        : base("PBKDF2-HMAC/SHA3-384", () => new Sha3Digest(384), 600_000) { }
    
    public Pbkdf2Sha3384(int iterations = 600_000) 
        : base("PBKDF2-HMAC/SHA3-384", () => new Sha3Digest(384), iterations) { }
}
