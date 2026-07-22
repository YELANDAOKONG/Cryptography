using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha384 : Pbkdf2Base
{
    public Pbkdf2Sha384() 
        : base("PBKDF2-HMAC/SHA-384", () => new Sha384Digest(), 600_000) { }
    
    public Pbkdf2Sha384(int iterations = 600_000) 
        : base("PBKDF2-HMAC/SHA-384", () => new Sha384Digest(), iterations) { }
}
