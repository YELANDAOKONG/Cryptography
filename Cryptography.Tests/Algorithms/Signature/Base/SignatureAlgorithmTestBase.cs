using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Signature.Base;

public abstract class SignatureAlgorithmTestBase<T> where T : ISignatureAlgorithm, new()
{
    protected readonly T Algorithm = new();
    
    // Virtual property to control skipping heavy tests (RSA 4096+)
    protected virtual bool SkipHeavyKeyGeneration => false;

    protected abstract string ExpectedIdentifier { get; }

    private bool ShouldSkip()
    {
        if (!SkipHeavyKeyGeneration) return false;
        
        // Only run heavy tests if explicitly enabled in environment
        var env = Environment.GetEnvironmentVariable("CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY");
        return env != "1";
    }

    [Fact]
    public void Identifier_ShouldReturnCorrectName()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier());
    }

    [Fact]
    public void GenerateKeyPair_ShouldReturnValidKeys()
    {
        if (ShouldSkip()) return;

        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();

        Assert.NotNull(publicKey);
        Assert.NotEmpty(publicKey);
        Assert.NotNull(privateKey);
        Assert.NotEmpty(privateKey);
    }

    [Fact]
    public void SignAndVerify_ShouldWorkWithRandomData()
    {
        if (ShouldSkip()) return;

        // Arrange
        var data = new byte[128];
        new Random().NextBytes(data);
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();

        // Act
        var signature = Algorithm.Sign(data, privateKey);
        var isValid = Algorithm.Verify(data, signature, publicKey);

        // Assert
        Assert.NotNull(signature);
        Assert.NotEmpty(signature);
        Assert.True(isValid, $"Signature verification failed for {ExpectedIdentifier}");
    }

    [Fact]
    public void Verify_WithTamperedData_ShouldReturnFalse()
    {
        if (ShouldSkip()) return;

        // Arrange
        var data = new byte[128];
        new Random().NextBytes(data);
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();
        var signature = Algorithm.Sign(data, privateKey);

        // Tamper with data (flip first bit)
        data[0] ^= 0xFF;

        // Act
        var isValid = Algorithm.Verify(data, signature, publicKey);

        // Assert
        Assert.False(isValid, $"Verification succeeded with tampered data for {ExpectedIdentifier}");
    }

    [Fact]
    public void Verify_WithTamperedSignature_ShouldReturnFalse()
    {
        if (ShouldSkip()) return;

        // Arrange
        var data = new byte[128];
        new Random().NextBytes(data);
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
