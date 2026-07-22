using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Encryption;

public class ChaCha20Poly1305 : IEncryptionAlgorithm
{
    private const int KeySize = 32; // 256 bits
    private const int NonceSize = 12; // 96 bits (IETF)
    private const int TagSize = 16; // 128 bits

    public string Identifier() => "CHACHA20-POLY1305";

    public byte[] GenerateKey(int keySizeInBits = 256)
    {
        if (keySizeInBits != 0 && keySizeInBits != 256)
            throw new ArgumentException("ChaCha20Poly1305 key size must be 256 bits.", nameof(keySizeInBits));
            
        return RandomNumberGenerator.GetBytes(KeySize);
    }

    public byte[] GenerateIv(int length = 96)
    {
        // length param is typically in bits for this interface.
        // 96 bits = 12 bytes.
        var byteLength = length == 12 ? 12 : 
                         length == 96 ? 12 : 
                         throw new ArgumentException("ChaCha20Poly1305 nonce must be 96 bits (12 bytes).", nameof(length));

        return RandomNumberGenerator.GetBytes(byteLength);
    }

    public (byte[] CipherText, byte[]? Tag, byte[]? Iv) Encrypt(byte[] data, byte[] key, byte[]? iv = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(key);
        
        if (key.Length != KeySize)
            throw new ArgumentException($"Key must be {KeySize} bytes.", nameof(key));

        var nonce = iv ?? GenerateIv(NonceSize * 8);
        if (nonce.Length != NonceSize)
            throw new ArgumentException($"Nonce must be {NonceSize} bytes.", nameof(iv));

        var cipherText = new byte[data.Length];
        var tag = new byte[TagSize];

        using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key);
        chacha.Encrypt(nonce, data, cipherText, tag);

        return (cipherText, tag, nonce);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] key, byte[]? iv = null, byte[]? tag = null)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(tag);
        
        if (iv == null)
            throw new ArgumentNullException(nameof(iv), "Nonce (IV) is required for decryption.");
        
        if (key.Length != KeySize)
            throw new ArgumentException($"Key must be {KeySize} bytes.", nameof(key));
        
        if (iv.Length != NonceSize)
            throw new ArgumentException($"Nonce must be {NonceSize} bytes.", nameof(iv));
            
        if (tag.Length != TagSize)
            throw new ArgumentException($"Tag must be {TagSize} bytes.", nameof(tag));

        var plainText = new byte[cipherText.Length];

        using var chacha = new System.Security.Cryptography.ChaCha20Poly1305(key);
        chacha.Decrypt(iv, cipherText, tag, plainText);

        return plainText;
    }

    public (byte[]? Tag, byte[]? Iv) Encrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null)
    {
        // AEAD algorithms require processing the whole block to generate the Tag.
        // We buffer the stream here.
        using var ms = new MemoryStream();
        inputStream.CopyTo(ms);
        var inputData = ms.ToArray();

        var (cipherText, tag, nonce) = Encrypt(inputData, key, iv);
        
        outputStream.Write(cipherText);
        return (tag, nonce);
    }

    public void Decrypt(Stream inputStream, Stream outputStream, byte[] key, byte[]? iv = null, byte[]? tag = null)
    {
        using var ms = new MemoryStream();
        inputStream.CopyTo(ms);
        var cipherText = ms.ToArray();

        var plainText = Decrypt(cipherText, key, iv, tag);
        
        outputStream.Write(plainText);
    }
}
