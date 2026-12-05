namespace Cryptography.Enums;

// These values are stored in the binary format.
public enum DerivationAlgorithms
{
    // HKDF - SHA-2
    HkdfSha256 = 0,
    HkdfSha384 = 1,
    HkdfSha512 = 2,

    // HKDF - SHA-3
    HkdfSha3256 = 3,
    HkdfSha3384 = 4,
    HkdfSha3512 = 5,

    // KMAC
    Kmac128Kdf = 6,
    Kmac256Kdf = 7,
    
    // PBKDF2 - SHA-2
    Pbkdf2Sha256 = 8,
    Pbkdf2Sha384 = 9,
    Pbkdf2Sha512 = 10,

    // PBKDF2 - SHA-3
    Pbkdf2Sha3256 = 11,
    Pbkdf2Sha3384 = 12,
    Pbkdf2Sha3512 = 13,

    // Memory-Hard Algorithms
    Scrypt = 14,
    Argon2Id = 15,
    Bcrypt = 16,
}
