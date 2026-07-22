using Cryptography.Entities;

namespace Cryptography.Tests.Entities;

public class CertificateTests
{
    [Fact]
    public void Level_ShouldDefaultToDisabledValidation()
    {
        var certificate = new Certificate();

        Assert.Equal(-1, certificate.Level);
    }

    [Fact]
    public void Level_ShouldAcceptLongValues()
    {
        var certificate = new Certificate { Level = long.MaxValue };

        Assert.Equal(long.MaxValue, certificate.Level);
    }
}
