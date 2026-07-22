using Cryptography.Algorithms.Authentication;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using System.Text;
using Xunit;

namespace Cryptography.Tests.Algorithms.Authentication;

public class HmacTests
{
    [Theory]
    [InlineData(AuthenticationAlgorithms.HmacSha256, "HMAC/SHA-256", 32)]
    [InlineData(AuthenticationAlgorithms.HmacSha384, "HMAC/SHA-384", 48)]
    [InlineData(AuthenticationAlgorithms.HmacSha512, "HMAC/SHA-512", 64)]
    [InlineData(AuthenticationAlgorithms.HmacSha3256, "HMAC/SHA3-256", 32)]
    [InlineData(AuthenticationAlgorithms.HmacSha3384, "HMAC/SHA3-384", 48)]
    [InlineData(AuthenticationAlgorithms.HmacSha3512, "HMAC/SHA3-512", 64)]
    public void HmacAlgorithms_ShouldComputeCorrectly(
        AuthenticationAlgorithms enumValue, 
        string expectedId, 
        int expectedLength)
    {
        // Arrange
        var algorithm = AlgorithmFactory.GetAlgorithm(Cryptography.Models.AlgorithmType.Authentication, enumValue) as IAuthenticationAlgorithm;
        Assert.NotNull(algorithm);

        var key = System.Text.Encoding.UTF8.GetBytes("SuperSecretKey");
        var data = System.Text.Encoding.UTF8.GetBytes("Hello HMAC");

        // Act
        var identifier = algorithm.Identifier();
        var mac = algorithm.Compute(key, data);

        // Assert
        Assert.Equal(expectedId, identifier);
        Assert.Equal(expectedLength, mac.Length);
    }

    [Fact]
    public void Hmac_Compute_WithTruncatedOutput_ShouldWork()
    {
        // Test specifically on one instance (SHA256) for truncation logic in Base class
        var algorithm = new HmacSha256();
        var key = new byte[32];
        var data = new byte[100];

        // Request only 16 bytes (128 bits)
        var mac = algorithm.Compute(key, data, 16);

        Assert.Equal(16, mac.Length);
    }

    [Fact]
    public void Hmac_Compute_WithTooLargeOutput_ShouldThrow()
    {
        var algorithm = new HmacSha256(); // Max 32 bytes
        var key = new byte[32];
        var data = new byte[100];

        // Request 64 bytes (too big for SHA256)
        Assert.Throws<ArgumentOutOfRangeException>(() => 
            algorithm.Compute(key, data, 64));
    }

    [Fact]
    public void Hmac_Stream_ShouldProduceSameResultAsByteArray()
    {
        var algorithm = new HmacSha512();
        var key = System.Text.Encoding.UTF8.GetBytes("Key");
        var data = System.Text.Encoding.UTF8.GetBytes("Stream Data Verification");

        // Compute via byte[]
        var expected = algorithm.Compute(key, data);

        // Compute via Stream
        using var stream = new MemoryStream(data);
        var actual = algorithm.Compute(key, stream);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Hmac_Deterministic_Check()
    {
        var algorithm = new HmacSha3256();
        var key = new byte[] { 0x01, 0x02, 0x03 };
        var data = new byte[] { 0xAA, 0xBB, 0xCC };

        var mac1 = algorithm.Compute(key, data);
        var mac2 = algorithm.Compute(key, data);

        Assert.Equal(mac1, mac2);
    }
}
