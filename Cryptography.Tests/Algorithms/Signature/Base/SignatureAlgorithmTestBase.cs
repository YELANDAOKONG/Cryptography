using System.Security.Cryptography;

using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Signature.Base;

public abstract class SignatureAlgorithmTestBase<T> where T : ISignatureAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    [Fact]
    public void Identifier_ShouldReturnCorrectName()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
    }

    [SignatureFact]
    public virtual void GenerateKeyPair_ShouldReturnValidKeys()
    {
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();

        Assert.NotNull(publicKey);
        Assert.NotEmpty(publicKey);
        Assert.NotNull(privateKey);
        Assert.NotEmpty(privateKey);
    }

    [SignatureFact]
    public virtual void SignAndVerify_ShouldWorkWithRandomData()
    {
        var data = RandomNumberGenerator.GetBytes(128);
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();

        // Act
        var signature = Algorithm.Sign(data, privateKey);
        var isValid = Algorithm.Verify(data, signature, publicKey);

        // Assert
        Assert.NotNull(signature);
        Assert.NotEmpty(signature);
        Assert.True(isValid, $"Signature verification failed for {ExpectedIdentifier}");
    }

    [SignatureFact]
    public virtual void Verify_WithTamperedData_ShouldReturnFalse()
    {
        var data = RandomNumberGenerator.GetBytes(128);
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();
        var signature = Algorithm.Sign(data, privateKey);

        // Tamper with data (flip first bit)
        data[0] ^= 0xFF;

        // Act
        var isValid = Algorithm.Verify(data, signature, publicKey);

        // Assert
        Assert.False(isValid, $"Verification succeeded with tampered data for {ExpectedIdentifier}");
    }

    [SignatureFact]
    public virtual void Verify_WithTamperedSignature_ShouldReturnFalse()
    {
        var data = RandomNumberGenerator.GetBytes(128);
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();
        var signature = Algorithm.Sign(data, privateKey);

        // Tamper with signature
        signature[0] ^= 0xFF;

        // Act
        var isValid = Algorithm.Verify(data, signature, publicKey);

        // Assert
        Assert.False(isValid, $"Verification succeeded with tampered signature for {ExpectedIdentifier}");
    }
}
