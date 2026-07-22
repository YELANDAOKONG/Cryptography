using Cryptography.Algorithms.Encoding;

namespace Cryptography.Tests.Algorithms.Encoding;

public class Base64Tests
{
    private readonly Base64 _algorithm = new();

    [Fact]
    public void Identifier_ShouldReturnBase64()
    {
        // Arrange & Act
        var identifier = _algorithm.Identifier();

        // Assert
        Assert.Equal("BASE64", identifier);
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("f", "Zg==")]
    [InlineData("fo", "Zm8=")]
    [InlineData("foo", "Zm9v")]
    [InlineData("foob", "Zm9vYg==")]
    [InlineData("fooba", "Zm9vYmE=")]
    [InlineData("foobar", "Zm9vYmFy")]
    public void Encode_WithRfcVectors_ShouldReturnCorrectBase64(string input, string expected)
    {
        // Arrange
        var inputBytes = System.Text.Encoding.UTF8.GetBytes(input);
        var expectedBytes = System.Text.Encoding.UTF8.GetBytes(expected);

        // Act
        var result = _algorithm.Encode(inputBytes);

        // Assert
        Assert.Equal(expectedBytes, result);
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("f", "Zg==")]
    [InlineData("fo", "Zm8=")]
    [InlineData("foo", "Zm9v")]
    [InlineData("foob", "Zm9vYg==")]
    [InlineData("fooba", "Zm9vYmE=")]
    [InlineData("foobar", "Zm9vYmFy")]
    public void Decode_WithRfcVectors_ShouldReturnCorrectRawData(string expectedOutput, string inputBase64)
    {
        // Arrange
        var inputBytes = System.Text.Encoding.UTF8.GetBytes(inputBase64);
        var expectedBytes = System.Text.Encoding.UTF8.GetBytes(expectedOutput);

        // Act
        var result = _algorithm.Decode(inputBytes);

        // Assert
        Assert.Equal(expectedBytes, result);
    }

    [Fact]
    public void Encode_Stream_ShouldWriteCorrectData()
    {
        // Arrange
        var inputString = "Hello Stream World";
        var inputBytes = System.Text.Encoding.UTF8.GetBytes(inputString);
        var expectedBase64 = Convert.ToBase64String(inputBytes); // Use System built-in for verification
        var expectedBytes = System.Text.Encoding.UTF8.GetBytes(expectedBase64);

        using var inputStream = new MemoryStream(inputBytes);
        using var outputStream = new MemoryStream();

        // Act
        _algorithm.Encode(inputStream, outputStream);

        // Assert
        var resultBytes = outputStream.ToArray();
        Assert.Equal(expectedBytes, resultBytes);
    }

    [Fact]
    public void Decode_Stream_ShouldWriteCorrectData()
    {
        // Arrange
        var expectedString = "Hello Stream World";
        var expectedBytes = System.Text.Encoding.UTF8.GetBytes(expectedString);
        var inputBase64 = Convert.ToBase64String(expectedBytes);
        var inputBytes = System.Text.Encoding.UTF8.GetBytes(inputBase64);

        using var inputStream = new MemoryStream(inputBytes);
        using var outputStream = new MemoryStream();

        // Act
        _algorithm.Decode(inputStream, outputStream);

        // Assert
        var resultBytes = outputStream.ToArray();
        Assert.Equal(expectedBytes, resultBytes);
    }

    [Fact]
    public void RoundTrip_WithRandomBinaryData_ShouldMatchOriginal()
    {
        // Arrange
        var originalData = new byte[1024];
        new Random().NextBytes(originalData);

        // Act
        var encoded = _algorithm.Encode(originalData);
        var decoded = _algorithm.Decode(encoded);

        // Assert
        Assert.NotEqual(originalData, encoded); // Sanity check
        Assert.Equal(originalData, decoded);
    }

    [Fact]
    public void Decode_WithInvalidBase64String_ShouldThrowFormatException()
    {
        // Arrange
        // "Invalid!" contains '!', which is not a valid Base64 character
        var invalidBase64 = "Invalid!"u8.ToArray();

        // Act & Assert
        Assert.Throws<FormatException>(() => _algorithm.Decode(invalidBase64));
    }

    [Fact]
    public void Encode_WithNullInput_ShouldReturnEmptyArray()
    {
        // Arrange
        byte[]? input = null;

        // Act
        // Based on implementation, null inputs return empty arrays for byte[] overloads
        var result = _algorithm.Encode(input!); 

        // Assert
        Assert.Empty(result);
    }
    
    [Fact]
    public void Decode_WithNullInput_ShouldReturnEmptyArray()
    {
        // Arrange
        byte[]? input = null;

        // Act
        var result = _algorithm.Decode(input!);

        // Assert
        Assert.Empty(result);
    }
}
