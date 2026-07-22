using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class Pbkdf2Sha256 : Pbkdf2Base
{
    // OWASP 2023 Recommendation: 600,000 iterations for SHA256
    public Pbkdf2Sha256() 
        : base("PBKDF2-HMAC/SHA-256", HashAlgorithmName.SHA256, 600_000) { }
    
    public Pbkdf2Sha256(int iterations = 600_000) 
        : base("PBKDF2-HMAC/SHA-256", HashAlgorithmName.SHA256, iterations) { }
}