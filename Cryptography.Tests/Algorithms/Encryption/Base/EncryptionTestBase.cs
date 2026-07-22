using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Encryption.Base;

public abstract class EncryptionAlgorithmTestBase<T>
    where T : ISymmetricEncryptionAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    protected abstract int ExpectedKeySizeBits { get; }

    [Fact]
    public void Identifier_ShouldReturnCorrectName()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
    }

    [Fact]
    public void Type_ShouldReturnEncryption()
    {
        Assert.Equal(AlgorithmType.Encryption, Algorithm.Type);
    }

    [Fact]
    public void KeySize_ShouldBeFixed()
    {
        Assert.Equal(ExpectedKeySizeBits / 8, Algorithm.KeySizeBytes);
        Assert.Equal(Algorithm.KeySizeBytes, Algorithm.GenerateKey().Length);
    }
}
