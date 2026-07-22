using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha3512 : Pbkdf2Base
{
    public Pbkdf2Sha3512() 
        : base("PBKDF2-HMAC/SHA3-512", HashAlgorithmName.SHA3_512, 210_000) { }
    
    public Pbkdf2Sha3512(int iterations = 210_000) 
        : base("PBKDF2-HMAC/SHA3-512", HashAlgorithmName.SHA3_512, iterations) { }
}