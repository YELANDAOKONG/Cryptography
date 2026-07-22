using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Digest.Base;

public abstract class ShakeAlgorithmTestBase<T> where T : IDigestAlgorithm, new()
{
    protected readonly T Algorithm = new();
    
    protected abstract string ExpectedIdentifier { get; }
    protected abstract int DefaultLength { get; }

    [Fact]
    public void Identifier_ShouldReturnCorrectName()
    {
        Assert.Equal(ExpectedIdentifier, Algorithm.Identifier());
    }

    [Fact]
    public void Compute_WithDefaultLength_ShouldReturnCorrectSize()
    {
        // Arrange
        var data = new byte[10];
        new Random().NextBytes(data);

        // Act
        var result = Algorithm.Compute(data);

        // Assert
        Assert.Equal(DefaultLength, result.Length);
    }

    [Theory]
    [InlineData(10)]
    [InlineData(100)]
    [InlineData(1000)] // Test XOF property (length > internal state/default)
    public void Compute_WithCustomLength_ShouldReturnExactSize(int requestedLength)
    {
        // Arrange
        var data = new byte[32];
        new Random().NextBytes(data);

        // Act
        var result = Algorithm.Compute(data, requestedLength);

        // Assert
        Assert.Equal(requestedLength, result.Length);
    }

    [Fact]
    public void Compute_StreamAndByteArray_ShouldReturnSameResult()
    {
        // Arrange
        var data = new byte[256];
        new Random().NextBytes(data);
        using var stream = new MemoryStream(data);

        // Act
        var resultBytes = Algorithm.Compute(data, 64);
        var resultStream = Algorithm.Compute(stream, 64);

        // Assert
        Assert.Equal(resultBytes, resultStream);
    }

    [Fact]
    public void Compute_SameInput_ShouldBeDeterministic()
    {
        // Arrange
        var data = new byte[32];
        new Random().NextBytes(data);
        var length = 128;

        // Act
        var run1 = Algorithm.Compute(data, length);
        var run2 = Algorithm.Compute(data, length);

        // Assert
        Assert.Equal(run1, run2);
    }
}
