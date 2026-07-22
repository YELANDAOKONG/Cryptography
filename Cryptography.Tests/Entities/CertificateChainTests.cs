using Cryptography.Entities;

namespace Cryptography.Tests.Entities;

public class CertificateChainTests
{
    [Fact]
    public void Constructor_ShouldInitializeWithEmptyList()
    {
        var chain = new CertificateChain();

        Assert.NotNull(chain.Certificates);
        Assert.Empty(chain.Certificates);
    }

    [Fact]
    public void Certificates_ShouldBeSettable()
    {
        var cert1 = new Certificate { Subject = "First" };
        var cert2 = new Certificate { Subject = "Second" };

        var chain = new CertificateChain
        {
            Certificates = new List<Certificate> { cert1, cert2 }
        };

        Assert.Equal(2, chain.Certificates.Count);
        Assert.Equal("First", chain.Certificates[0].Subject);
        Assert.Equal("Second", chain.Certificates[1].Subject);
    }

    [Fact]
    public void Certificates_ShouldSupportModification()
    {
        var chain = new CertificateChain();
        var cert = new Certificate { Subject = "Test" };

        chain.Certificates.Add(cert);

        Assert.Single(chain.Certificates);
        Assert.Equal("Test", chain.Certificates[0].Subject);
    }
}