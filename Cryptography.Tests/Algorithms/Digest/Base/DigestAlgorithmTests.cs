using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Digest.Base;

public abstract class DigestAlgorithmTests<T> where T : IDigestAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }
    protected abstract int ExpectedHashSize { get; }

    [Fact]
    public void Identifier_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier());
    }

    [Fact]
    public void Type_ShouldBeDigest()
    {
        Assert.Equal(Cryptography.Models.AlgorithmType.Digest, Algorithm.Type());
    }

    [Fact]
    public void Compute_WithStream_ShouldReturnCorrectLength()
    {
        // Arrange
        var data = "Stream Test Data"u8.ToArray();
        using var stream = new MemoryStream(data);

        // Act
        var result = Algorithm.Compute(stream);

        // Assert
        Assert.Equal(ExpectedHashSize, result.Length);
    }

    [Fact]
    public void Compute_WithTruncatedLength_ShouldReturnSubset()
    {
        // Arrange
        var data = "Truncate Test"u8.ToArray();
        var requestedLength = ExpectedHashSize / 2;

        // Act
        var fullHash = Algorithm.Compute(data);
        var truncatedHash = Algorithm.Compute(data, outputLength: requestedLength);

        // Assert
        Assert.Equal(requestedLength, truncatedHash.Length);
        Assert.Equal(fullHash[..requestedLength], truncatedHash);
    }
    
    [Fact]
    public void Compute_WithExcessiveLength_ShouldThrow()
    {
        var data = Array.Empty<byte>();
        Assert.Throws<ArgumentException>(() => Algorithm.Compute(data, outputLength: ExpectedHashSize + 1));
    }
}