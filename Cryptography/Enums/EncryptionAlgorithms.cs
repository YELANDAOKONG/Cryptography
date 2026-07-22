namespace Cryptography.Enums;

public enum EncryptionAlgorithms
{
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Twofish128Cbc,
    Twofish192Cbc,
    Twofish256Cbc,
    Twofish128Gcm,
    Twofish192Gcm,
    Twofish256Gcm,
    Threefish256Cbc,
    Threefish512Cbc,
    Threefish1024Cbc,
    
    ChaCha20Poly1305,     // IETF Standard (96-bit Nonce)
    // XChaCha20Poly1305, // Extended (192-bit Nonce)
}