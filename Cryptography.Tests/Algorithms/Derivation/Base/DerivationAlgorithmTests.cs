using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Derivation.Base;

public abstract class DerivationAlgorithmTests<T> where T : IDerivationAlgorithm, new()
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
        Assert.False(salt.All(b => b == 0)); // Unlikely to be all zeros
    }

    [Fact]
    public void DeriveKey_ShouldReturnCorrectLength()
    {
        // Arrange
        var inputKey = new byte[32];
        Random.Shared.NextBytes(inputKey);
        var outputLength = 64;

        // Act
        var derivedKey = Algorithm.DeriveKey(inputKey, outputLength: outputLength);

        // Assert
        Assert.Equal(outputLength, derivedKey.Length);
    }

    [Fact]
    public void DeriveKey_ShouldBeDeterministic()
    {
        // Arrange
        var inputKey = "SecretKeyMaterial"u8.ToArray();
        var salt = "RandomSalt"u8.ToArray();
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
        
        // Act
        var key1 = Algorithm.DeriveKey(inputKey, salt: [1, 2, 3]);
        var key2 = Algorithm.DeriveKey(inputKey, salt: [4, 5, 6]);

        // Assert
        Assert.NotEqual(key1, key2);
    }

    [Fact]
    public void DeriveKey_WithEmptyKeyMaterial_ShouldThrow()
    {
        Assert.Throws<ArgumentException>(() => 
            Algorithm.DeriveKey(Array.Empty<byte>()));
    }
}
