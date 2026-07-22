using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class GcmTestBase<T> : EncryptionAlgorithmTestBase<T> where T : IEncryptionAlgorithm, new()
{
    protected override int ExpectedIvSizeBytes => 12; // Standard GCM IV

    [Fact]
    public void Decrypt_TamperedData_ShouldThrowException()
    {
        // Arrange
        var key = Algorithm.GenerateKey();
        var data = "Secret Data"u8.ToArray();
        var result = Algorithm.Encrypt(data, key);

        // Tamper with ciphertext (flip last bit)
        result.CipherText[^1] ^= 0x01;

        // Act & Assert
        Assert.Throws<CryptographicException>(() => 
            Algorithm.Decrypt(result.CipherText, key, result.Iv, result.Tag));
    }

    [Fact]
    public void Decrypt_TamperedTag_ShouldThrowException()
    {
        // Arrange
        var key = Algorithm.GenerateKey();
        var data = "Secret Data"u8.ToArray();
        var result = Algorithm.Encrypt(data, key);

        // Tamper with tag
        if (result.Tag != null)
        {
            result.Tag[0] ^= 0x01;
            
            // Act & Assert
            Assert.Throws<CryptographicException>(() => 
                Algorithm.Decrypt(result.CipherText, key, result.Iv, result.Tag));
        }
    }
}