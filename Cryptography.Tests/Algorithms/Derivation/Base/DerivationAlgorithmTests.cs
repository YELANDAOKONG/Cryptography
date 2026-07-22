using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Derivation.Base;

public abstract class DerivationAlgorithmTests<T>
    where T : IKeyDerivationAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    [Fact]
    public void Metadata_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
        Assert.Equal(AlgorithmType.Derivation, Algorithm.Type);
    }

    [Fact]
    public void DeriveKey_ShouldReturnRequestedLength()
    {
        var inputKey = new byte[32];
        Random.Shared.NextBytes(inputKey);

        Assert.Equal(64, Algorithm.DeriveKey(inputKey, 64).Length);
    }

    [Fact]
    public void DeriveKey_ShouldBeDeterministic()
    {
        var inputKey = "SecretKeyMaterial"u8.ToArray();
        var salt = "RandomSalt"u8.ToArray();
        var context = "ApplicationInfo"u8.ToArray();

        var key1 = Algorithm.DeriveKey(inputKey, 32, salt, context);
        var key2 = Algorithm.DeriveKey(inputKey, 32, salt, context);

        Assert.Equal(key1, key2);
    }

    [Fact]
    public void DeriveKey_WithDifferentSalt_ShouldProduceDifferentKeys()
    {
        var inputKey = "SecretKeyMaterial"u8.ToArray();

        var key1 = Algorithm.DeriveKey(inputKey, 32, [1, 2, 3]);
        var key2 = Algorithm.DeriveKey(inputKey, 32, [4, 5, 6]);

        Assert.NotEqual(key1, key2);
    }

    [Fact]
    public void DeriveKey_WithEmptyKeyMaterial_ShouldThrow()
    {
        Assert.Throws<ArgumentException>(() => Algorithm.DeriveKey([], 32));
    }
}
