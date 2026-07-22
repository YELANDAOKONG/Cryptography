namespace Cryptography.Enums;

public enum SignatureAlgorithms
{
    // EdDSA
    Ed25519,
    Ed448,

    // ML-DSA
    MlDsa44,
    HashMlDsa44,
    MlDsa65,
    HashMlDsa65,
    MlDsa87,
    HashMlDsa87,

    // FN-DSA (draft FIPS 206)
    FnDsa512,
    FnDsa1024,

    // SLH-DSA
    SlhDsaSha2128S,
    SlhDsaShake128S,
    SlhDsaSha2128F,
    SlhDsaShake128F,
    SlhDsaSha2192S,
    SlhDsaShake192S,
    SlhDsaSha2192F,
    SlhDsaShake192F,
    SlhDsaSha2256S,
    SlhDsaShake256S,
    SlhDsaSha2256F,
    SlhDsaShake256F,
    HashSlhDsaSha2128S,
    HashSlhDsaShake128S,
    HashSlhDsaSha2128F,
    HashSlhDsaShake128F,
    HashSlhDsaSha2192S,
    HashSlhDsaShake192S,
    HashSlhDsaSha2192F,
    HashSlhDsaShake192F,
    HashSlhDsaSha2256S,
    HashSlhDsaShake256S,
    HashSlhDsaSha2256F,
    HashSlhDsaShake256F,

    // ECDSA - NIST P256
    EcdsaNistP256Sha256,
    EcdsaNistP256Sha384,
    EcdsaNistP256Sha512,
    EcdsaNistP256Sha3256,
    EcdsaNistP256Sha3384,
    EcdsaNistP256Sha3512,

    // ECDSA - NIST P384
    EcdsaNistP384Sha256,
    EcdsaNistP384Sha384,
    EcdsaNistP384Sha512,
    EcdsaNistP384Sha3256,
    EcdsaNistP384Sha3384,
    EcdsaNistP384Sha3512,

    // ECDSA - NIST P521
    EcdsaNistP521Sha256,
    EcdsaNistP521Sha384,
    EcdsaNistP521Sha512,
    EcdsaNistP521Sha3256,
    EcdsaNistP521Sha3384,
    EcdsaNistP521Sha3512,

    // ECDSA - Brainpool P256
    EcdsaBrainpoolP256Sha256,
    EcdsaBrainpoolP256Sha384,
    EcdsaBrainpoolP256Sha512,
    EcdsaBrainpoolP256Sha3256,
    EcdsaBrainpoolP256Sha3384,
    EcdsaBrainpoolP256Sha3512,

    // ECDSA - Brainpool P384
    EcdsaBrainpoolP384Sha256,
    EcdsaBrainpoolP384Sha384,
    EcdsaBrainpoolP384Sha512,
    EcdsaBrainpoolP384Sha3256,
    EcdsaBrainpoolP384Sha3384,
    EcdsaBrainpoolP384Sha3512,

    // ECDSA - Brainpool P512
    EcdsaBrainpoolP512Sha256,
    EcdsaBrainpoolP512Sha384,
    EcdsaBrainpoolP512Sha512,
    EcdsaBrainpoolP512Sha3256,
    EcdsaBrainpoolP512Sha3384,
    EcdsaBrainpoolP512Sha3512,

    // ECDSA - Secp256k1
    EcdsaSecp256K1Sha256,
    EcdsaSecp256K1Sha384,
    EcdsaSecp256K1Sha512,
    EcdsaSecp256K1Sha3256,
    EcdsaSecp256K1Sha3384,
    EcdsaSecp256K1Sha3512,

    // RSA 1024
    Rsa1024Pkcs1Sha256,
    Rsa1024Pkcs1Sha384,
    Rsa1024Pkcs1Sha512,
    Rsa1024Pkcs1Sha3256,
    Rsa1024Pkcs1Sha3384,
    Rsa1024Pkcs1Sha3512,
    Rsa1024PssSha256,
    Rsa1024PssSha384,
    Rsa1024PssSha512,
    Rsa1024PssSha3256,
    Rsa1024PssSha3384,
    Rsa1024PssSha3512,

    // RSA 2048
    Rsa2048Pkcs1Sha256,
    Rsa2048Pkcs1Sha384,
    Rsa2048Pkcs1Sha512,
    Rsa2048Pkcs1Sha3256,
    Rsa2048Pkcs1Sha3384,
    Rsa2048Pkcs1Sha3512,
    Rsa2048PssSha256,
    Rsa2048PssSha384,
    Rsa2048PssSha512,
    Rsa2048PssSha3256,
    Rsa2048PssSha3384,
    Rsa2048PssSha3512,

    // RSA 3072
    Rsa3072Pkcs1Sha256,
    Rsa3072Pkcs1Sha384,
    Rsa3072Pkcs1Sha512,
    Rsa3072Pkcs1Sha3256,
    Rsa3072Pkcs1Sha3384,
    Rsa3072Pkcs1Sha3512,
    Rsa3072PssSha256,
    Rsa3072PssSha384,
    Rsa3072PssSha512,
    Rsa3072PssSha3256,
    Rsa3072PssSha3384,
    Rsa3072PssSha3512,

    // RSA 4096
    Rsa4096Pkcs1Sha256,
    Rsa4096Pkcs1Sha384,
    Rsa4096Pkcs1Sha512,
    Rsa4096Pkcs1Sha3256,
    Rsa4096Pkcs1Sha3384,
    Rsa4096Pkcs1Sha3512,
    Rsa4096PssSha256,
    Rsa4096PssSha384,
    Rsa4096PssSha512,
    Rsa4096PssSha3256,
    Rsa4096PssSha3384,
    Rsa4096PssSha3512,

    // RSA 8192
    Rsa8192Pkcs1Sha256,
    Rsa8192Pkcs1Sha384,
    Rsa8192Pkcs1Sha512,
    Rsa8192Pkcs1Sha3256,
    Rsa8192Pkcs1Sha3384,
    Rsa8192Pkcs1Sha3512,
    Rsa8192PssSha256,
    Rsa8192PssSha384,
    Rsa8192PssSha512,
    Rsa8192PssSha3256,
    Rsa8192PssSha3384,
    Rsa8192PssSha3512,
}
