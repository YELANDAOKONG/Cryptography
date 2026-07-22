using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha3512 : Pbkdf2Base
{
    public Pbkdf2Sha3512() 
        : base("PBKDF2-HMAC/SHA3-512", () => new Sha3Digest(512), 210_000) { }
    
    public Pbkdf2Sha3512(int iterations = 210_000) 
        : base("PBKDF2-HMAC/SHA3-512", () => new Sha3Digest(512), iterations) { }
}
