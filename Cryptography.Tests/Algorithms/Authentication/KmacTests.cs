using Cryptography.Algorithms.Authentication;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Algorithms.Authentication;

public class KmacTests
{
    [Fact]
    public void Kmac128_ShouldHaveCorrectIdentifier()
    {
        var algo = new Kmac128();
        Assert.Equal("KMAC-128", algo.Identifier);
        Assert.Equal(Cryptography.Models.AlgorithmType.Authentication, ((IAlgorithm)algo).Type);
    }

    [Fact]
    public void Kmac256_ShouldHaveCorrectIdentifier()
    {
        var algo = new Kmac256();
        Assert.Equal("KMAC-256", algo.Identifier);
    }

    [Fact]
    public void Compute_ShouldBeDeterministic()
    {
        var algo = new Kmac256();
        var key = new byte[32]; 
        var data = System.Text.Encoding.UTF8.GetBytes("Test Data");
        new Random().NextBytes(key);

        var mac1 = algo.Compute(key, data);
        var mac2 = algo.Compute(key, data);

        Assert.Equal(mac1, mac2);
    }

    [Fact]
    public void Compute_WithCustomizationString_ShouldChangeOutput()
    {
        var key = new byte[32];
        var data = new byte[32];
        
        var algoStandard = new Kmac128(null);
        var algoCustom = new Kmac128(System.Text.Encoding.UTF8.GetBytes("My App Context"));

        var result1 = algoStandard.Compute(key, data);
        var result2 = algoCustom.Compute(key, data);

        Assert.NotEqual(result1, result2);
    }

    [Fact]
    public void Compute_WithVariableOutputLength_ShouldWork()
    {
        var algo = new Kmac128();
        var key = new byte[16];
        var data = new byte[16];

        var shortMac = algo.Compute(key, data, 16);
        var longMac = algo.Compute(key, data, 100);

        Assert.Equal(16, shortMac.Length);
        Assert.Equal(100, longMac.Length);
        // Fixed-output KMAC binds the requested length to the result.
        Assert.NotEqual(shortMac, longMac[..16]);
    }

    // NIST SP 800-185 KMAC and KMACXOF samples 1 and 4.
    [Theory]
    [InlineData(AuthenticationAlgorithms.Kmac128, "KMAC-128",
        "E5780B0D3EA6F7D3A429C5706AA43A00FADBD7D49628839E3187243F456EE14E")]
    [InlineData(AuthenticationAlgorithms.Kmac256, "KMAC-256",
        "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7" +
        "F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD")]
    [InlineData(AuthenticationAlgorithms.KmacXof128, "KMACXOF-128",
        "CD83740BBD92CCC8CF032B1481A0F4460E7CA9DD12B08A0C4031178BACD6EC35")]
    [InlineData(AuthenticationAlgorithms.KmacXof256, "KMACXOF-256",
        "1755133F1534752AAD0748F2C706FB5C784512CAB835CD15676B16C0C6647FA9" +
        "6FAA7AF634A0BF8FF6DF39374FA00FAD9A39E322A7C92065A64EB1FB0801EB2B")]
    public void Compute_MatchesNistVector(AuthenticationAlgorithms algorithm, string identifier, string expectedHex)
    {
        var customization = "My Tagged Application"u8.ToArray();
        var instance = algorithm switch
        {
            AuthenticationAlgorithms.Kmac256 => new Kmac256(customization),
            AuthenticationAlgorithms.KmacXof256 => new KmacXof256(customization),
            _ => AlgorithmFactory.GetAlgorithm<IAuthenticationAlgorithm>(AlgorithmType.Authentication, identifier)
        };
        var key = Convert.FromHexString("404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F");
        var data = Convert.FromHexString("00010203");
        var expected = Convert.FromHexString(expectedHex);
        using var stream = new MemoryStream(data);

        Assert.Equal(algorithm, AlgorithmFactory.GetAlgorithmEnum<AuthenticationAlgorithms>(
            AlgorithmType.Authentication, identifier));
        Assert.Equal(expected, instance.Compute(key, data));
        Assert.Equal(expected, instance.Compute(key, stream, expected.Length));
    }

    [Fact]
    public void Compute_StreamWithMultipleReads_MatchesByteArray()
    {
        var algorithm = new Kmac128();
        var key = new byte[32];
        var data = new byte[8193];
        data[^1] = 1;
        using var stream = new MemoryStream(data);

        Assert.Equal(algorithm.Compute(key, data), algorithm.Compute(key, stream));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Compute_InvalidOutputLength_ShouldThrow(int outputLength)
    {
        var algorithm = new Kmac128();
        var key = new byte[32];
        using var stream = new MemoryStream();

        Assert.Throws<ArgumentOutOfRangeException>(nameof(outputLength),
            () => algorithm.Compute(key, Array.Empty<byte>(), outputLength));
        Assert.Throws<ArgumentOutOfRangeException>(nameof(outputLength),
            () => algorithm.Compute(key, stream, outputLength));
    }
}
