using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Derivation.Base;

public abstract class SaltedDerivationAlgorithmTests<T>
    where T : IPasswordDerivationAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    [Fact]
    public void Metadata_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
        Assert.Equal(AlgorithmType.Derivation, Algorithm.Type);
        Assert.True(Algorithm.DefaultSaltSizeBytes >= 8);
    }

    [Fact]
    public void GenerateSalt_ShouldReturnRequestedLength()
    {
        var salt = Algorithm.GenerateSalt(16);

        Assert.Equal(16, salt.Length);
        Assert.Contains(salt, value => value != 0);
    }

    [Fact]
    public void GenerateSalt_ShouldUseDefaultLength()
    {
        Assert.Equal(Algorithm.DefaultSaltSizeBytes, Algorithm.GenerateSalt().Length);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void GenerateSalt_NonPositiveLength_ShouldThrow(int length)
    {
        Assert.Throws<ArgumentOutOfRangeException>(nameof(length), () => Algorithm.GenerateSalt(length));
    }

    [Fact]
    public void DeriveKey_ShouldReturnRequestedLength()
    {
        var salt = Algorithm.GenerateSalt();

        Assert.Equal(64, Algorithm.DeriveKey("password"u8.ToArray(), salt, 64).Length);
    }

    [Fact]
    public void DeriveKey_WithoutSalt_ShouldThrow()
    {
        var password = "password"u8.ToArray();

        Assert.ThrowsAny<ArgumentException>(() => Algorithm.DeriveKey(password, null!, 32));
        Assert.ThrowsAny<ArgumentException>(() => Algorithm.DeriveKey(password, [], 32));
    }

    [Fact]
    public void DeriveKey_EmptyPassword_ShouldThrow()
    {
        var salt = new byte[Algorithm.DefaultSaltSizeBytes];

        Assert.Throws<ArgumentException>("password", () => Algorithm.DeriveKey([], salt, 32));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void DeriveKey_NonPositiveOutputLength_ShouldThrow(int outputLength)
    {
        var password = "password"u8.ToArray();
        var salt = new byte[Algorithm.DefaultSaltSizeBytes];

        Assert.Throws<ArgumentOutOfRangeException>(nameof(outputLength),
            () => Algorithm.DeriveKey(password, salt, outputLength));
    }

    [Fact]
    public void DeriveKey_ShouldBeDeterministic()
    {
        var password = "SecretPassword"u8.ToArray();
        var salt = "RandomSalt123456"u8.ToArray();

        Assert.Equal(
            Algorithm.DeriveKey(password, salt, 32),
            Algorithm.DeriveKey(password, salt, 32));
    }

    [Fact]
    public void DeriveKey_WithDifferentSalt_ShouldProduceDifferentKeys()
    {
        var password = "SecretPassword"u8.ToArray();
        var salt1 = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var salt2 = new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 };

        Assert.NotEqual(
            Algorithm.DeriveKey(password, salt1, 32),
            Algorithm.DeriveKey(password, salt2, 32));
    }
}
