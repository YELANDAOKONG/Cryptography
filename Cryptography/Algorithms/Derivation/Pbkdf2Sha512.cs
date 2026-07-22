using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha512 : Pbkdf2Base
{
    // OWASP 2023 Recommendation: 210,000 iterations for SHA512
    public Pbkdf2Sha512() 
        : base("PBKDF2-HMAC/SHA-512", HashAlgorithmName.SHA512, 210_000) { }
    
    public Pbkdf2Sha512(int iterations = 210_000) 
        : base("PBKDF2-HMAC/SHA-512", HashAlgorithmName.SHA512, iterations) { }
}