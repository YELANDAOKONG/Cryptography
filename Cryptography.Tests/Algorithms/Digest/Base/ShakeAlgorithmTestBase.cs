using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Digest.Base;

public abstract class ShakeAlgorithmTestBase<T>
    where T : IExtendableOutputAlgorithm, new()
{
    protected readonly T Algorithm = new();

    protected abstract string ExpectedIdentifier { get; }

    protected abstract int DefaultLength { get; }

    [Fact]
    public void Metadata_ShouldBeCorrect()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier);
        Assert.Equal(AlgorithmType.Digest, Algorithm.Type);
        Assert.Equal(DefaultLength, Algorithm.DefaultOutputSizeBytes);
    }

    [Theory]
    [InlineData(10)]
    [InlineData(100)]
    [InlineData(1000)]
    public void Compute_WithRequestedLength_ShouldReturnExactSize(int requestedLength)
    {
        var result = Algorithm.Compute(Random.Shared.GetItems<byte>([1, 2, 3, 4], 32), requestedLength);

        Assert.Equal(requestedLength, result.Length);
    }

    [Fact]
    public void Compute_StreamAndByteArray_ShouldReturnSameResult()
    {
        var data = Random.Shared.GetItems<byte>([1, 2, 3, 4], 256);
        using var stream = new MemoryStream(data);

        Assert.Equal(Algorithm.Compute(data, 64), Algorithm.Compute(stream, 64));
    }

    [Fact]
    public void Compute_SameInput_ShouldBeDeterministic()
    {
        var data = "deterministic"u8.ToArray();

        Assert.Equal(Algorithm.Compute(data, 128), Algorithm.Compute(data, 128));
    }

    [Fact]
    public void Compute_WithInvalidLength_ShouldThrow()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Algorithm.Compute([], 0));
    }
}
