using System.Security.Cryptography;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class RsaOaepTestBase<T>
    where T : IAsymmetricEncryptionAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    protected abstract int ExpectedKeySizeBits { get; }

    [Fact]
    public void Metadata_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
        Assert.Equal(AlgorithmType.AsymmetricEncryption, Algorithm.Type);
        Assert.Equal(ExpectedKeySizeBits, Algorithm.KeySizeBits);
        Assert.Equal((ExpectedKeySizeBits / 8) - 66, Algorithm.MaxPlaintextSizeBytes);
    }

    [Fact]
    public void EncryptAndDecrypt_MaximumPlaintext_ShouldRoundTrip()
    {
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();
        var plaintext = RandomNumberGenerator.GetBytes(Algorithm.MaxPlaintextSizeBytes);

        var cipherText = Algorithm.Encrypt(plaintext, publicKey);
        var decrypted = Algorithm.Decrypt(cipherText, privateKey);

        Assert.Equal(ExpectedKeySizeBits / 8, cipherText.Length);
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_OversizedPlaintext_ShouldThrow()
    {
        var (publicKey, _) = Algorithm.GenerateKeyPair();
        var plaintext = new byte[Algorithm.MaxPlaintextSizeBytes + 1];

        Assert.Throws<ArgumentException>(() => Algorithm.Encrypt(plaintext, publicKey));
    }

    [Fact]
    public void Decrypt_TamperedCipherText_ShouldThrow()
    {
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();
        var cipherText = Algorithm.Encrypt("secret"u8.ToArray(), publicKey);
        cipherText[0] ^= 0x01;

        Assert.Throws<CryptographicException>(() => Algorithm.Decrypt(cipherText, privateKey));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void Decrypt_WrongCipherTextLength_ShouldThrow(int sizeOffset)
    {
        var cipherText = new byte[(Algorithm.KeySizeBits / 8) + sizeOffset];

        Assert.Throws<CryptographicException>(() => Algorithm.Decrypt(cipherText, []));
    }

    [Fact]
    public void EncryptAndDecrypt_NonRsaKeys_ShouldThrow()
    {
        using var otherAlgorithm = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = otherAlgorithm.ExportSubjectPublicKeyInfo();
        var privateKey = otherAlgorithm.ExportPkcs8PrivateKey();
        var cipherText = new byte[Algorithm.KeySizeBits / 8];

        Assert.Throws<ArgumentException>(nameof(publicKey), () => Algorithm.Encrypt([], publicKey));
        Assert.Throws<ArgumentException>(nameof(privateKey), () => Algorithm.Decrypt(cipherText, privateKey));
    }
}
