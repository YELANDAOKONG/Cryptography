namespace Cryptography.Enums;

public enum DerivationAlgorithms
{
    // HKDF - SHA-2
    HkdfSha256,
    HkdfSha384,
    HkdfSha512,

    // HKDF - SHA-3
    HkdfSha3256,
    HkdfSha3384,
    HkdfSha3512,

    // KMAC
    Kmac128Kdf,
    Kmac256Kdf,
    
    // PBKDF2 - SHA-2
    Pbkdf2Sha256,
    Pbkdf2Sha384,
    Pbkdf2Sha512,

    // PBKDF2 - SHA-3
    Pbkdf2Sha3256,
    Pbkdf2Sha3384,
    Pbkdf2Sha3512,

    // Memory-Hard Algorithms
    Scrypt,
    Argon2Id,
}