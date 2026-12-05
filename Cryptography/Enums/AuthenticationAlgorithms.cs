namespace Cryptography.Enums;

public enum AuthenticationAlgorithms
{
    Kmac128,
    Kmac256,
    
    // HMAC SHA-2
    HmacSha256,
    HmacSha384,
    HmacSha512,

    // HMAC SHA-3
    HmacSha3256,
    HmacSha3384,
    HmacSha3512,
    Aes128Cmac,
    Aes192Cmac,
    Aes256Cmac,
    Aes128Gmac,
    Aes192Gmac,
    Aes256Gmac,
    Poly1305,
}
