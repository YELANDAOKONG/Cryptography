using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Encapsulation.Base;

public abstract class MlKemTestsBase
{
    protected abstract IEncapsulationAlgorithm CreateAlgorithm();
    protected abstract string ExpectedIdentifier { get; }
    protected abstract int ExpectedSharedSecretLength { get; }
    protected abstract int ExpectedCipherTextLength { get; }

    [Fact]
    public void Identifier_ShouldReturnCorrectValue()
    {
        // Arrange
        var algorithm = CreateAlgorithm();

        // Act
        var identifier = algorithm.Identifier();

        // Assert
        Assert.Equal(ExpectedIdentifier, identifier);
    }

    [Fact]
    public void Type_ShouldReturnEncapsulation()
    {
        // Arrange
        var algorithm = CreateAlgorithm();

        // Act
        var type = ((IAlgorithm)algorithm).Type();

        // Assert
        Assert.Equal(Cryptography.Models.AlgorithmType.Encapsulation, type);
    }

    [Fact]
    public void GenerateKeyPair_ShouldReturnValidKeys()
    {
        // Arrange
        var algorithm = CreateAlgorithm();

        // Act
        var (publicKey, privateKey) = algorithm.GenerateKeyPair();

        // Assert
        Assert.NotNull(publicKey);
        Assert.NotNull(privateKey);
        Assert.NotEmpty(publicKey);
        Assert.NotEmpty(privateKey);
    }

    [Fact]
    public void Encapsulate_Decapsulate_ShouldResultInSameSharedSecret()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        var (publicKey, privateKey) = algorithm.GenerateKeyPair();

        // Act - Encapsulate
        var (cipherText, sharedSecretOriginal) = algorithm.Encapsulate(publicKey);

        // Assert - Encapsulation Output
        Assert.NotNull(cipherText);
        Assert.NotNull(sharedSecretOriginal);
        Assert.Equal(ExpectedCipherTextLength, cipherText.Length);
        Assert.Equal(ExpectedSharedSecretLength, sharedSecretOriginal.Length);

        // Act - Decapsulate
        var sharedSecretDerived = algorithm.Decapsulate(cipherText, privateKey);

        // Assert - Round Trip
        Assert.Equal(sharedSecretOriginal, sharedSecretDerived);
    }

    [Fact]
    public void Encapsulate_WithNullPublicKey_ShouldThrowArgumentNullException()
    {
        // Arrange
        var algorithm = CreateAlgorithm();

        // Act & Assert
        Assert.Throws<ArgumentNullException>(() => algorithm.Encapsulate(null!));
    }

    [Fact]
    public void Encapsulate_WithGarbagePublicKey_ShouldThrowArgumentException()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        var garbageKey = new byte[100]; // Invalid length/format
        new Random().NextBytes(garbageKey);

        // Act & Assert
        // The implementation wraps BouncyCastle exceptions in ArgumentException
        Assert.Throws<ArgumentException>(() => algorithm.Encapsulate(garbageKey));
    }

    [Fact]
    public void Decapsulate_WithNullInputs_ShouldThrowArgumentNullException()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        var dummyKey = new byte[10];

        // Act & Assert
        Assert.Throws<ArgumentNullException>(() => algorithm.Decapsulate(null!, dummyKey));
        Assert.Throws<ArgumentNullException>(() => algorithm.Decapsulate(dummyKey, null!));
    }

    [Fact]
    public void Decapsulate_WithInvalidCipherLength_ShouldThrowArgumentException()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        var (_, privateKey) = algorithm.GenerateKeyPair();
        var invalidCipherText = new byte[ExpectedCipherTextLength - 1]; // Too short

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => algorithm.Decapsulate(invalidCipherText, privateKey));
        // Assert.Contains("Cipher text length mismatch", ex.Message);
        Assert.Contains("Invalid private key or cipher text", ex.Message);
    }

    [Fact]
    public void Decapsulate_WithGarbagePrivateKey_ShouldThrowArgumentException()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        var cipherText = new byte[ExpectedCipherTextLength];
        var garbagePrivateKey = new byte[100]; // Invalid format

        // Act & Assert
        Assert.Throws<ArgumentException>(() => algorithm.Decapsulate(cipherText, garbagePrivateKey));
    }

    [Fact]
    public void Decapsulate_WithWrongPrivateKey_ShouldReturnDifferentSecret()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        
        // Generate two distinct pairs
        var (pk1, _) = algorithm.GenerateKeyPair();
        var (_, sk2) = algorithm.GenerateKeyPair();

        var (cipherText, sharedSecretOriginal) = algorithm.Encapsulate(pk1);

        // Act
        // Decapsulate the ciphertext (meant for key 1) using key 2
        // ML-KEM has implicit rejection: it shouldn't throw, but return a garbage secret
        var sharedSecretDerived = algorithm.Decapsulate(cipherText, sk2);

        // Assert
        Assert.NotEqual(sharedSecretOriginal, sharedSecretDerived);
        Assert.Equal(ExpectedSharedSecretLength, sharedSecretDerived.Length);
    }

    [Fact]
    public void Decapsulate_WithModifiedCipherText_ShouldReturnDifferentSecret()
    {
        // Arrange
        var algorithm = CreateAlgorithm();
        var (pk, sk) = algorithm.GenerateKeyPair();
        var (cipherText, sharedSecretOriginal) = algorithm.Encapsulate(pk);

        // Corrupt the last byte of the ciphertext
        cipherText[^1] ^= 0xFF; 

        // Act
        // Implicit rejection expected
        var sharedSecretDerived = algorithm.Decapsulate(cipherText, sk);

        // Assert
        Assert.NotEqual(sharedSecretOriginal, sharedSecretDerived);
    }
}
