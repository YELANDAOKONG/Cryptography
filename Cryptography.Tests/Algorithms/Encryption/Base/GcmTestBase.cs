using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class GcmTestBase<T> : EncryptionAlgorithmTestBase<T>
    where T : IAuthenticatedEncryptionAlgorithm, new()
{
    [Fact]
    public void NonceAndTagSizes_ShouldBeFixed()
    {
        Assert.Equal(12, Algorithm.NonceSizeBytes);
        Assert.Equal(16, Algorithm.TagSizeBytes);
        Assert.Equal(Algorithm.NonceSizeBytes, Algorithm.GenerateNonce().Length);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void EncryptAndDecrypt_WrongKeyOrNonceLength_ShouldThrow(int sizeOffset)
    {
        var key = new byte[Algorithm.KeySizeBytes];
        var nonce = new byte[Algorithm.NonceSizeBytes];
        var tag = new byte[Algorithm.TagSizeBytes];
        var wrongKey = new byte[key.Length + sizeOffset];
        var wrongNonce = new byte[nonce.Length + sizeOffset];
        var data = Array.Empty<byte>();

        Assert.Throws<ArgumentException>("key", () => Algorithm.Encrypt(data, wrongKey, nonce));
        Assert.Throws<ArgumentException>("nonce", () => Algorithm.Encrypt(data, key, wrongNonce));
        Assert.Throws<ArgumentException>("key", () => Algorithm.Decrypt(data, wrongKey, nonce, tag));
        Assert.Throws<ArgumentException>("nonce", () => Algorithm.Decrypt(data, key, wrongNonce, tag));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void Decrypt_WrongTagLength_ShouldThrow(int sizeOffset)
    {
        var key = new byte[Algorithm.KeySizeBytes];
        var nonce = new byte[Algorithm.NonceSizeBytes];
        var tag = new byte[Algorithm.TagSizeBytes + sizeOffset];

        Assert.Throws<ArgumentException>("tag", () => Algorithm.Decrypt([], key, nonce, tag));
    }

    [Fact]
    public void RoundTrip_ByteArray_WithAssociatedData_ShouldSucceed()
    {
        var key = Algorithm.GenerateKey();
        var data = RandomNumberGenerator.GetBytes(1024);
        var associatedData = "record-header"u8.ToArray();

        var result = Algorithm.Encrypt(data, key, associatedData: associatedData);
        var decrypted = Algorithm.Decrypt(
            result.CipherText,
            key,
            result.Nonce,
            result.Tag,
            associatedData);

        Assert.NotEqual(data, result.CipherText);
        Assert.Equal(data, decrypted);
    }

    [Fact]
    public void RoundTrip_Stream_ShouldSucceed()
    {
        var key = Algorithm.GenerateKey();
        var data = RandomNumberGenerator.GetBytes(5000);
        var associatedData = "stream-header"u8.ToArray();
        using var plainInput = new MemoryStream(data);
        using var encryptedOutput = new MemoryStream();
        using var decryptedOutput = new MemoryStream();

        var metadata = Algorithm.Encrypt(
            plainInput,
            encryptedOutput,
            key,
            associatedData: associatedData);
        encryptedOutput.Position = 0;
        Algorithm.Decrypt(
            encryptedOutput,
            decryptedOutput,
            key,
            metadata.Nonce,
            metadata.Tag,
            associatedData);

        Assert.Equal(data, decryptedOutput.ToArray());
    }

    [Fact]
    public void Decrypt_TamperedCipherText_ShouldThrow()
    {
        var key = Algorithm.GenerateKey();
        var result = Algorithm.Encrypt("Secret Data"u8.ToArray(), key);
        result.CipherText[^1] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() =>
            Algorithm.Decrypt(result.CipherText, key, result.Nonce, result.Tag));
    }

    [Fact]
    public void Decrypt_TamperedAssociatedData_ShouldThrow()
    {
        var key = Algorithm.GenerateKey();
        var result = Algorithm.Encrypt(
            "Secret Data"u8.ToArray(),
            key,
            associatedData: "header-a"u8.ToArray());

        Assert.ThrowsAny<CryptographicException>(() =>
            Algorithm.Decrypt(
                result.CipherText,
                key,
                result.Nonce,
                result.Tag,
                "header-b"u8.ToArray()));
    }

    [Fact]
    public void StreamDecrypt_TamperedTag_ShouldNotWritePlaintext()
    {
        var key = Algorithm.GenerateKey();
        var data = RandomNumberGenerator.GetBytes(8192);
        using var plainInput = new MemoryStream(data);
        using var encryptedOutput = new MemoryStream();
        var metadata = Algorithm.Encrypt(plainInput, encryptedOutput, key);
        metadata.Tag[0] ^= 0x01;
        encryptedOutput.Position = 0;
        using var decryptedOutput = new MemoryStream();

        Assert.ThrowsAny<CryptographicException>(() => Algorithm.Decrypt(
            encryptedOutput,
            decryptedOutput,
            key,
            metadata.Nonce,
            metadata.Tag));
        Assert.Equal(0, decryptedOutput.Length);
    }
}
