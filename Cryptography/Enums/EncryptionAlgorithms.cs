namespace Cryptography.Enums;

// These values are stored in the binary format.
public enum EncryptionAlgorithms
{
    Aes128Cbc = 0,
    Aes192Cbc = 1,
    Aes256Cbc = 2,
    Aes128Gcm = 3,
    Aes192Gcm = 4,
    Aes256Gcm = 5,
    Twofish128Cbc = 6,
    Twofish192Cbc = 7,
    Twofish256Cbc = 8,
    Twofish128Gcm = 9,
    Twofish192Gcm = 10,
    Twofish256Gcm = 11,
    Threefish256Cbc = 12,
    Threefish512Cbc = 13,
    Threefish1024Cbc = 14,
    
    ChaCha20Poly1305 = 15,     // IETF Standard (96-bit Nonce)
    Aes128Ccm = 16,
    Aes192Ccm = 17,
    Aes256Ccm = 18,
    Aes128Ccm8 = 19,
    Aes128Ctr = 20,
    Aes192Ctr = 21,
    Aes256Ctr = 22,
    Aes128Xts = 23,
    Aes256Xts = 24,
    Aes128GcmSiv = 25,
    Aes256GcmSiv = 26,
    XChaCha20Poly1305 = 27,
}
