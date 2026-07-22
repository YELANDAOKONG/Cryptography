using System.Security.Cryptography;
using Cryptography.Algorithms.Encryption;
using Xunit;
using ChaCha20Poly1305 = Cryptography.Algorithms.Encryption.ChaCha20Poly1305;

namespace Cryptography.Tests.Algorithms.Encryption;

public class ChaCha20Poly1305Tests
{
    private readonly ChaCha20Poly1305 _algorithm = new();

    [Fact]
    public void Identifier_ShouldReturnCorrectValue()
    {
        Assert.Equal("CHACHA20-POLY1305", _algorithm.Identifier());
    }

    [Fact]
    public void GenerateKey_ShouldReturn32Bytes()
    {
        var key = _algorithm.GenerateKey();
        Assert.Equal(32, key.Length);
    }

    [Fact]
    public void GenerateKey_WithInvalidSize_ShouldThrow()
    {
        Assert.Throws<ArgumentException>(() => _algorithm.GenerateKey(128));
    }

    [Fact]
    public void GenerateIv_ShouldReturn12Bytes()
    {
        // Test default (96 bits)
        var iv = _algorithm.GenerateIv();
        Assert.Equal(12, iv.Length);

        // Test explicit bits
        var ivBits = _algorithm.GenerateIv(96);
        Assert.Equal(12, ivBits.Length);
        
        // Test explicit bytes
        var ivBytes = _algorithm.GenerateIv(12);
        Assert.Equal(12, ivBytes.Length);
    }

    [Fact]
    public void EncryptDecrypt_RoundTrip_ShouldWork()
    {
        // Arrange
        var key = _algorithm.GenerateKey();
        var data = System.Text.Encoding.UTF8.GetBytes("Hello ChaCha20!");

        // Act - Encrypt
        var (cipherText, tag, iv) = _algorithm.Encrypt(data, key);

        // Assert - Encrypt
        Assert.NotNull(cipherText);
        Assert.NotNull(tag);
        Assert.NotNull(iv);
        Assert.Equal(16, tag.Length); // Poly1305 tag is 16 bytes
        Assert.NotEqual(data, cipherText);

        // Act - Decrypt
        var plainText = _algorithm.Decrypt(cipherText, key, iv, tag);

        // Assert - Decrypt
        Assert.Equal(data, plainText);
    }

    [Fact]
    public void Decrypt_TamperedData_ShouldThrow()
    {
        var key = _algorithm.GenerateKey();
        var data = new byte[32];
        var (cipherText, tag, iv) = _algorithm.Encrypt(data, key);

        // Tamper with CipherText
        cipherText[0] ^= 0xFF;

        // ChaCha20Poly1305 throws AuthenticationTagMismatchException instead of generic CryptographicException
        Assert.Throws<AuthenticationTagMismatchException>(() => 
            _algorithm.Decrypt(cipherText, key, iv, tag));
    }

    [Fact]
    public void Decrypt_TamperedTag_ShouldThrow()
    {
        var key = _algorithm.GenerateKey();
        var data = new byte[32];
        var (cipherText, tag, iv) = _algorithm.Encrypt(data, key);

        // Fix CS8602: Assert tag is not null before dereferencing
        Assert.NotNull(tag);

        // Tamper with Tag
        tag[0] ^= 0xFF;

        // ChaCha20Poly1305 throws AuthenticationTagMismatchException instead of generic CryptographicException
        Assert.Throws<AuthenticationTagMismatchException>(() => 
            _algorithm.Decrypt(cipherText, key, iv, tag));
    }

    [Fact]
    public void Stream_EncryptDecrypt_ShouldWork()
    {
        // Arrange
        var key = _algorithm.GenerateKey();
        var data = System.Text.Encoding.UTF8.GetBytes("Stream Test Data");
        
        using var inputStream = new MemoryStream(data);
        using var encryptedStream = new MemoryStream();
        using var decryptedStream = new MemoryStream();

        // Act - Encrypt
        var (tag, iv) = _algorithm.Encrypt(inputStream, encryptedStream, key);

        // Prepare for decryption
        encryptedStream.Position = 0;

        // Act - Decrypt
        _algorithm.Decrypt(encryptedStream, decryptedStream, key, iv, tag);

        // Assert
        var decryptedData = decryptedStream.ToArray();
        Assert.Equal(data, decryptedData);
    }
}
