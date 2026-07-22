using Cryptography.Entities;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateChainSerializerTests
{
    [Fact]
    public void SerializeAndDeserialize_ShouldPreserveOrder()
    {
        var (leaf, _) = CertificateTestData.CreateCertificate("leaf");
        var (root, _) = CertificateTestData.CreateCertificate("root");
        var chain = new CertificateChain { Certificates = [leaf, root] };

        var decoded = CertificateChainSerializer.Deserialize(
            CertificateChainSerializer.Serialize(chain));

        Assert.Equal(["leaf", "root"], decoded.Certificates.Select(certificate => certificate.Subject));
    }
}
