using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Digest.Base;

public abstract class DigestAlgorithmTests<T> where T : IDigestAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    protected abstract int ExpectedHashSize { get; }

    [Fact]
    public void Metadata_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
        Assert.Equal(AlgorithmType.Digest, Algorithm.Type);
        Assert.Equal(ExpectedHashSize, Algorithm.DigestSizeBytes);
    }

    [Fact]
    public void Compute_WithStream_ShouldReturnCorrectLength()
    {
        using var stream = new MemoryStream("Stream Test Data"u8.ToArray());

        var result = Algorithm.Compute(stream);

        Assert.Equal(ExpectedHashSize, result.Length);
    }

    [Fact]
    public void Compute_StreamAndByteArray_ShouldMatch()
    {
        var data = "same input"u8.ToArray();
        using var stream = new MemoryStream(data);

        Assert.Equal(Algorithm.Compute(data), Algorithm.Compute(stream));
    }
}
