using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class EncryptionAlgorithmTestBase<T> where T : IEncryptionAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }
    protected abstract int ExpectedKeySizeBits { get; }
    // GCM standard IV is 12 bytes, CBC usually matches block size
    protected abstract int ExpectedIvSizeBytes { get; } 

    [Fact]
    public void Identifier_ShouldReturnCorrectName()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier());
    }

    [Fact]
    public void GenerateKey_ShouldReturnCorrectLength()
    {
        var key = Algorithm.GenerateKey();
        Assert.Equal(ExpectedKeySizeBits / 8, key.Length);
    }

    [Fact]
    public void GenerateIv_ShouldReturnCorrectLength()
    {
        var iv = Algorithm.GenerateIv();
        Assert.Equal(ExpectedIvSizeBytes, iv.Length);
    }

    [Fact]
    public void RoundTrip_ByteArray_ShouldEncryptAndDecrypt()
    {
        // Arrange
        var key = Algorithm.GenerateKey();
        var data = new byte[1024]; // 1KB random data
        new Random().NextBytes(data);

        // Act
        var result = Algorithm.Encrypt(data, key);
        var decrypted = Algorithm.Decrypt(result.CipherText, key, result.Iv, result.Tag);

        // Assert
        Assert.NotNull(result.CipherText);
        Assert.NotEmpty(result.CipherText);
        Assert.NotEqual(data, result.CipherText); // Ciphertext should not match plaintext
        Assert.Equal(data, decrypted);
    }

    [Fact]
    public void RoundTrip_Stream_ShouldEncryptAndDecrypt()
    {
        // Arrange
        var key = Algorithm.GenerateKey();
        var data = new byte[5000]; // Large enough to trigger buffer loops
        new Random().NextBytes(data);

        using var plainInput = new MemoryStream(data);
        using var encryptedOutput = new MemoryStream();
        using var decryptedOutput = new MemoryStream();

        // Act - Encrypt
        var (tag, iv) = Algorithm.Encrypt(plainInput, encryptedOutput, key);
        
        // Prepare for Decrypt
        encryptedOutput.Position = 0;

        // Act - Decrypt
        Algorithm.Decrypt(encryptedOutput, decryptedOutput, key, iv, tag);

        // Assert
        Assert.Equal(data, decryptedOutput.ToArray());
    }
}
