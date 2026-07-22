using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class CbcTestBase<T> : EncryptionAlgorithmTestBase<T> where T : IEncryptionAlgorithm, new()
{
    [Fact]
    public void Decrypt_WithWrongKey_ShouldThrowOrProduceGarbage()
    {
        // Arrange
        var key = Algorithm.GenerateKey();
        var wrongKey = Algorithm.GenerateKey();
        var data = new byte[32]; // 2 blocks
        new Random().NextBytes(data);
        
        var result = Algorithm.Encrypt(data, key);

        // Act & Assert
        // CBC might throw padding exception, or return garbage depending on how the garbage aligns with padding
        try 
        {
            var decrypted = Algorithm.Decrypt(result.CipherText, wrongKey, result.Iv, result.Tag);
            Assert.NotEqual(data, decrypted);
        }
        catch (CryptographicException)
        {
            // Exception is also an acceptable outcome (Padding error)
        }
    }
}