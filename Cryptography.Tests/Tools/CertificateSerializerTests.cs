using Cryptography.Entities;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateSerializerTests
{
    [Fact]
    public void SerializeAndDeserialize_ShouldRoundTripCertificate()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");
        certificate.Extensions["policy"] = "strict";
        certificate.Data["tenant"] = "example";

        var encoded = CertificateSerializer.Serialize(certificate);
        var decoded = CertificateSerializer.Deserialize(encoded);

        Assert.Equal(certificate.Serial, decoded.Serial);
        Assert.Equal(certificate.Subject, decoded.Subject);
        Assert.Equal(certificate.MasterKey.KeyId, decoded.MasterKey.KeyId);
        Assert.Equal(certificate.MasterKey.PublicKey, decoded.MasterKey.PublicKey);
        Assert.Equal(certificate.Fingerprint, decoded.Fingerprint);
        Assert.Equal("strict", decoded.Extensions["policy"]);
        Assert.Equal("example", decoded.Data["tenant"]);
    }

    [Fact]
    public void GetUnsignedPayload_ShouldSortDictionaryKeys()
    {
        var (first, _) = CertificateTestData.CreateCertificate("subject");
        var second = CertificateSerializer.Deserialize(CertificateSerializer.Serialize(first));
        first.Extensions.Clear();
        second.Extensions.Clear();
        first.Extensions["b"] = "2";
        first.Extensions["a"] = "1";
        second.Extensions["a"] = "1";
        second.Extensions["b"] = "2";

        Assert.Equal(
            CertificateSerializer.GetUnsignedPayload(first),
            CertificateSerializer.GetUnsignedPayload(second));
    }

    [Fact]
    public void Deserialize_WithTrailingData_ShouldThrow()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");
        var encoded = CertificateSerializer.Serialize(certificate);
        Array.Resize(ref encoded, encoded.Length + 1);

        Assert.Throws<FormatException>(() => CertificateSerializer.Deserialize(encoded));
    }
}
