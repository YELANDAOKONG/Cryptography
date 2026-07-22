using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha3384 : Pbkdf2Base
{
    public Pbkdf2Sha3384() 
        : base("PBKDF2-HMAC/SHA3-384", HashAlgorithmName.SHA3_384, 600_000) { }
    
    public Pbkdf2Sha3384(int iterations = 600_000) 
        : base("PBKDF2-HMAC/SHA3-384", HashAlgorithmName.SHA3_384, iterations) { }
}