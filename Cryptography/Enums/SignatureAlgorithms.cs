namespace Cryptography.Enums;

// These values are stored in the binary format.
public enum SignatureAlgorithms
{
    // EdDSA
    Ed25519 = 0,
    Ed448 = 1,

    // ML-DSA
    MlDsa44 = 2,
    HashMlDsa44 = 3,
    MlDsa65 = 4,
    HashMlDsa65 = 5,
    MlDsa87 = 6,
    HashMlDsa87 = 7,

    // FN-DSA (draft FIPS 206)
    FnDsa512 = 8,
    FnDsa1024 = 9,

    // SLH-DSA
    SlhDsaSha2128S = 10,
    SlhDsaShake128S = 11,
    SlhDsaSha2128F = 12,
    SlhDsaShake128F = 13,
    SlhDsaSha2192S = 14,
    SlhDsaShake192S = 15,
    SlhDsaSha2192F = 16,
    SlhDsaShake192F = 17,
    SlhDsaSha2256S = 18,
    SlhDsaShake256S = 19,
    SlhDsaSha2256F = 20,
    SlhDsaShake256F = 21,
    HashSlhDsaSha2128S = 22,
    HashSlhDsaShake128S = 23,
    HashSlhDsaSha2128F = 24,
    HashSlhDsaShake128F = 25,
    HashSlhDsaSha2192S = 26,
    HashSlhDsaShake192S = 27,
    HashSlhDsaSha2192F = 28,
    HashSlhDsaShake192F = 29,
    HashSlhDsaSha2256S = 30,
    HashSlhDsaShake256S = 31,
    HashSlhDsaSha2256F = 32,
    HashSlhDsaShake256F = 33,

    // ECDSA - NIST P256
    EcdsaNistP256Sha256 = 34,
    EcdsaNistP256Sha384 = 35,
    EcdsaNistP256Sha512 = 36,
    EcdsaNistP256Sha3256 = 37,
    EcdsaNistP256Sha3384 = 38,
    EcdsaNistP256Sha3512 = 39,

    // ECDSA - NIST P384
    EcdsaNistP384Sha256 = 40,
    EcdsaNistP384Sha384 = 41,
    EcdsaNistP384Sha512 = 42,
    EcdsaNistP384Sha3256 = 43,
    EcdsaNistP384Sha3384 = 44,
    EcdsaNistP384Sha3512 = 45,

    // ECDSA - NIST P521
    EcdsaNistP521Sha256 = 46,
    EcdsaNistP521Sha384 = 47,
    EcdsaNistP521Sha512 = 48,
    EcdsaNistP521Sha3256 = 49,
    EcdsaNistP521Sha3384 = 50,
    EcdsaNistP521Sha3512 = 51,

    // ECDSA - Brainpool P256
    EcdsaBrainpoolP256Sha256 = 52,
    EcdsaBrainpoolP256Sha384 = 53,
    EcdsaBrainpoolP256Sha512 = 54,
    EcdsaBrainpoolP256Sha3256 = 55,
    EcdsaBrainpoolP256Sha3384 = 56,
    EcdsaBrainpoolP256Sha3512 = 57,

    // ECDSA - Brainpool P384
    EcdsaBrainpoolP384Sha256 = 58,
    EcdsaBrainpoolP384Sha384 = 59,
    EcdsaBrainpoolP384Sha512 = 60,
    EcdsaBrainpoolP384Sha3256 = 61,
    EcdsaBrainpoolP384Sha3384 = 62,
    EcdsaBrainpoolP384Sha3512 = 63,

    // ECDSA - Brainpool P512
    EcdsaBrainpoolP512Sha256 = 64,
    EcdsaBrainpoolP512Sha384 = 65,
    EcdsaBrainpoolP512Sha512 = 66,
    EcdsaBrainpoolP512Sha3256 = 67,
    EcdsaBrainpoolP512Sha3384 = 68,
    EcdsaBrainpoolP512Sha3512 = 69,

    // ECDSA - Secp256k1
    EcdsaSecp256K1Sha256 = 70,
    EcdsaSecp256K1Sha384 = 71,
    EcdsaSecp256K1Sha512 = 72,
    EcdsaSecp256K1Sha3256 = 73,
    EcdsaSecp256K1Sha3384 = 74,
    EcdsaSecp256K1Sha3512 = 75,

    // RSA 1024
    Rsa1024Pkcs1Sha256 = 76,
    Rsa1024Pkcs1Sha384 = 77,
    Rsa1024Pkcs1Sha512 = 78,
    Rsa1024Pkcs1Sha3256 = 79,
    Rsa1024Pkcs1Sha3384 = 80,
    Rsa1024Pkcs1Sha3512 = 81,
    Rsa1024PssSha256 = 82,
    Rsa1024PssSha384 = 83,
    Rsa1024PssSha512 = 84,
    Rsa1024PssSha3256 = 85,
    Rsa1024PssSha3384 = 86,
    Rsa1024PssSha3512 = 87,

    // RSA 2048
    Rsa2048Pkcs1Sha256 = 88,
    Rsa2048Pkcs1Sha384 = 89,
    Rsa2048Pkcs1Sha512 = 90,
    Rsa2048Pkcs1Sha3256 = 91,
    Rsa2048Pkcs1Sha3384 = 92,
    Rsa2048Pkcs1Sha3512 = 93,
    Rsa2048PssSha256 = 94,
    Rsa2048PssSha384 = 95,
    Rsa2048PssSha512 = 96,
    Rsa2048PssSha3256 = 97,
    Rsa2048PssSha3384 = 98,
    Rsa2048PssSha3512 = 99,

    // RSA 3072
    Rsa3072Pkcs1Sha256 = 100,
    Rsa3072Pkcs1Sha384 = 101,
    Rsa3072Pkcs1Sha512 = 102,
    Rsa3072Pkcs1Sha3256 = 103,
    Rsa3072Pkcs1Sha3384 = 104,
    Rsa3072Pkcs1Sha3512 = 105,
    Rsa3072PssSha256 = 106,
    Rsa3072PssSha384 = 107,
    Rsa3072PssSha512 = 108,
    Rsa3072PssSha3256 = 109,
    Rsa3072PssSha3384 = 110,
    Rsa3072PssSha3512 = 111,

    // RSA 4096
    Rsa4096Pkcs1Sha256 = 112,
    Rsa4096Pkcs1Sha384 = 113,
    Rsa4096Pkcs1Sha512 = 114,
    Rsa4096Pkcs1Sha3256 = 115,
    Rsa4096Pkcs1Sha3384 = 116,
    Rsa4096Pkcs1Sha3512 = 117,
    Rsa4096PssSha256 = 118,
    Rsa4096PssSha384 = 119,
    Rsa4096PssSha512 = 120,
    Rsa4096PssSha3256 = 121,
    Rsa4096PssSha3384 = 122,
    Rsa4096PssSha3512 = 123,

    // RSA 8192
    Rsa8192Pkcs1Sha256 = 124,
    Rsa8192Pkcs1Sha384 = 125,
    Rsa8192Pkcs1Sha512 = 126,
    Rsa8192Pkcs1Sha3256 = 127,
    Rsa8192Pkcs1Sha3384 = 128,
    Rsa8192Pkcs1Sha3512 = 129,
    Rsa8192PssSha256 = 130,
    Rsa8192PssSha384 = 131,
    Rsa8192PssSha512 = 132,
    Rsa8192PssSha3256 = 133,
    Rsa8192PssSha3384 = 134,
    Rsa8192PssSha3512 = 135,
}
