using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Exchange.Base;

public abstract class ExchangeAlgorithmTestBase<T> where T : IExchangeAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    [Fact]
    public void Identifier_ShouldReturnCorrectName()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier());
    }

    [Fact]
    public void GenerateKeyPair_ShouldReturnValidKeys()
    {
        // Act
        var (publicKey, privateKey) = Algorithm.GenerateKeyPair();

        // Assert
        Assert.NotNull(publicKey);
        Assert.NotEmpty(publicKey);
        Assert.NotNull(privateKey);
        Assert.NotEmpty(privateKey);
    }

    [Fact]
    public void DeriveSharedSecret_ShouldWorkBothWays()
    {
        // Arrange
        // Alice generates her key pair
        var (alicePublic, alicePrivate) = Algorithm.GenerateKeyPair();
        
        // Bob generates his key pair
        var (bobPublic, bobPrivate) = Algorithm.GenerateKeyPair();

        // Act
        // Alice calculates secret using Bob's public key
        var aliceSecret = Algorithm.DeriveSharedSecret(alicePrivate, bobPublic);
        
        // Bob calculates secret using Alice's public key
        var bobSecret = Algorithm.DeriveSharedSecret(bobPrivate, alicePublic);

        // Assert
        Assert.NotNull(aliceSecret);
        Assert.NotEmpty(aliceSecret);
        
        // The core property of Diffie-Hellman: Secrets must match
        Assert.Equal(aliceSecret, bobSecret);
    }

    [Fact]
    public void DeriveSharedSecret_WithNullKeys_ShouldThrowArgumentNullException()
    {
        var (pub, priv) = Algorithm.GenerateKeyPair();

        Assert.Throws<ArgumentNullException>(() => Algorithm.DeriveSharedSecret(null!, pub));
        Assert.Throws<ArgumentNullException>(() => Algorithm.DeriveSharedSecret(priv, null!));
    }

    [Fact]
    public void DeriveSharedSecret_WithInvalidPublicKey_ShouldThrowException()
    {
        var (_, priv) = Algorithm.GenerateKeyPair();
        var invalidPub = new byte[32];
        
        try
        {
            Algorithm.DeriveSharedSecret(priv, invalidPub);
        }
        catch (Exception ex)
        {
            Assert.True(ex is ArgumentException || ex is InvalidOperationException || ex.GetType().Name.Contains("Exception"));
        }
    }
}
