using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class CbcTestBase<T> : EncryptionAlgorithmTestBase<T>
    where T : ICbcEncryptionAlgorithm, new()
{
    protected abstract int ExpectedIvSizeBytes { get; }

    [Fact]
    public void IvSize_ShouldBeFixed()
    {
        Assert.Equal(ExpectedIvSizeBytes, Algorithm.IvSizeBytes);
        Assert.Equal(Algorithm.IvSizeBytes, Algorithm.GenerateIv().Length);
    }

    [Fact]
    public void RoundTrip_ByteArray_ShouldEncryptAndDecrypt()
    {
        var key = Algorithm.GenerateKey();
        var data = RandomNumberGenerator.GetBytes(1024);

        var result = Algorithm.Encrypt(data, key);
        var decrypted = Algorithm.Decrypt(result.CipherText, key, result.Iv);

        Assert.NotEqual(data, result.CipherText);
        Assert.Equal(data, decrypted);
    }

    [Fact]
    public void RoundTrip_Stream_ShouldEncryptAndDecrypt()
    {
        var key = Algorithm.GenerateKey();
        var data = RandomNumberGenerator.GetBytes(5000);
        using var plainInput = new MemoryStream(data);
        using var encryptedOutput = new MemoryStream();
        using var decryptedOutput = new MemoryStream();

        var iv = Algorithm.Encrypt(plainInput, encryptedOutput, key);
        encryptedOutput.Position = 0;
        Algorithm.Decrypt(encryptedOutput, decryptedOutput, key, iv);

        Assert.Equal(data, decryptedOutput.ToArray());
    }

    [Fact]
    public void Decrypt_WithWrongKey_ShouldThrowOrProduceDifferentData()
    {
        var key = Algorithm.GenerateKey();
        var wrongKey = Algorithm.GenerateKey();
        var data = RandomNumberGenerator.GetBytes(32);
        var result = Algorithm.Encrypt(data, key);

        try
        {
            var decrypted = Algorithm.Decrypt(result.CipherText, wrongKey, result.Iv);
            Assert.NotEqual(data, decrypted);
        }
        catch (CryptographicException)
        {
            // Invalid PKCS#7 padding is an expected wrong-key outcome for CBC.
        }
    }
}
