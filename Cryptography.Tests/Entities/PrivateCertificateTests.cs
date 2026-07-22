using Cryptography.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Entities;

public sealed class PrivateCertificateTests
{
    [Fact]
    public void Matches_WithSubsetOfPublicSubkeys_ShouldSucceed()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");
        var subKey = CertificateSerializer.Deserialize(
            CertificateSerializer.Serialize(certificate)).MasterKey;
        subKey.KeyId = Guid.NewGuid();
        certificate.SubKeys.Add(subKey);
        var privateCertificate = new PrivateCertificate
        {
            CertificateId = certificate.Serial,
            MasterKey = new PrivateKeyStorage { KeyId = certificate.MasterKey.KeyId },
            SubKeys = [new PrivateKeyStorage { KeyId = subKey.KeyId }]
        };

        Assert.True(privateCertificate.Matches(certificate));
    }

    [Fact]
    public void Matches_WithDuplicatePrivateSubkey_ShouldFail()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");
        var subKey = CertificateSerializer.Deserialize(
            CertificateSerializer.Serialize(certificate)).MasterKey;
        subKey.KeyId = Guid.NewGuid();
        certificate.SubKeys.Add(subKey);
        var privateCertificate = new PrivateCertificate
        {
            CertificateId = certificate.Serial,
            MasterKey = new PrivateKeyStorage { KeyId = certificate.MasterKey.KeyId },
            SubKeys =
            [
                new PrivateKeyStorage { KeyId = subKey.KeyId },
                new PrivateKeyStorage { KeyId = subKey.KeyId }
            ]
        };

        Assert.False(privateCertificate.Matches(certificate));
    }
}
