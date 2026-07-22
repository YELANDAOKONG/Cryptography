using Cryptography.Algorithms.Authentication;
using Cryptography.Interfaces;
using System.Text;

namespace Cryptography.Tests.Algorithms.Authentication;

public class KmacTests
{
    [Fact]
    public void Kmac128_ShouldHaveCorrectIdentifier()
    {
        var algo = new Kmac128();
        Assert.Equal("KMAC-128", algo.Identifier());
        Assert.Equal(Cryptography.Models.AlgorithmType.Authentication, ((IAlgorithm)algo).Type());
    }

    [Fact]
    public void Kmac256_ShouldHaveCorrectIdentifier()
    {
        var algo = new Kmac256();
        Assert.Equal("KMAC-256", algo.Identifier());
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

        // KMAC allows arbitrary length output
        var shortMac = algo.Compute(key, data, 16);
        var longMac = algo.Compute(key, data, 100);

        Assert.Equal(16, shortMac.Length);
        Assert.Equal(100, longMac.Length);
        
        // Note: Unlike SHAKE, KMAC outputting 100 bytes does NOT necessarily start 
        // with the same bytes as KMAC outputting 16 bytes if the implementation 
        // encodes the requested length into the padding (which NIST SP 800-185 does NOT required 
        // for the output itself, but XOFs usually extend).
        // Actually, for XOFs like KMAC: Output(L) is a prefix of Output(L+N).
        Assert.Equal(shortMac, longMac[..16]);
    }
}
