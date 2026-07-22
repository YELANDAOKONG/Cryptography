using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Derivation.Base;

public abstract class SaltedDerivationAlgorithmTests<T> where T : IDerivationAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    [Fact]
    public void Identifier_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier());
    }

    [Fact]
    public void Type_ShouldBeDerivation()
    {
        Assert.Equal(AlgorithmType.Derivation, Algorithm.Type());
    }

    [Fact]
    public void GenerateSalt_ShouldReturnCorrectLength()
    {
        // Act
        var salt = Algorithm.GenerateSalt(16);

        // Assert
        Assert.NotNull(salt);
        Assert.Equal(16, salt.Length);
        Assert.False(salt.All(b => b == 0));
    }

    [Fact]
    public void DeriveKey_ShouldReturnCorrectLength()
    {
        // Arrange
        var inputKey = new byte[32];
        Random.Shared.NextBytes(inputKey);
        var outputLength = 64;
        
        // Salt is required for these algorithms
        var salt = Algorithm.GenerateSalt();

        // Act
        var derivedKey = Algorithm.DeriveKey(inputKey, salt, outputLength);

        // Assert
        Assert.Equal(outputLength, derivedKey.Length);
    }
    
    [Fact]
    public void DeriveKey_WithoutSalt_ShouldThrow()
    {
        var inputKey = new byte[32];
        
        // Assert
        Assert.Throws<ArgumentException>(() => Algorithm.DeriveKey(inputKey, null));
        Assert.Throws<ArgumentException>(() => Algorithm.DeriveKey(inputKey, Array.Empty<byte>()));
    }

    [Fact]
    public void DeriveKey_ShouldBeDeterministic()
    {
        // Arrange
        var inputKey = "SecretKeyMaterial"u8.ToArray();
        var salt = "RandomSalt123456"u8.ToArray(); // At least 8 bytes for Argon2
        var info = "ApplicationInfo"u8.ToArray();

        // Act
        var key1 = Algorithm.DeriveKey(inputKey, salt, 32, info);
        var key2 = Algorithm.DeriveKey(inputKey, salt, 32, info);

        // Assert
        Assert.Equal(key1, key2);
    }

    [Fact]
    public void DeriveKey_WithDifferentSalt_ShouldProduceDifferentKeys()
    {
        // Arrange
        var inputKey = "SecretKeyMaterial"u8.ToArray();
        // Salt must be >= 8 bytes for Argon2
        var salt1 = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var salt2 = new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 };
        
        // Act
        var key1 = Algorithm.DeriveKey(inputKey, salt: salt1);
        var key2 = Algorithm.DeriveKey(inputKey, salt: salt2);

        // Assert
        Assert.NotEqual(key1, key2);
    }
}
