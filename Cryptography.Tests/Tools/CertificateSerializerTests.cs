using Cryptography.Entities;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateSerializerTests
{
    [Fact]
    public void SerializeAndSign_WithOversizedCertificate_ShouldRejectTheSameCertificate()
    {
        var certificate = new Certificate { Subject = "oversized" };
        certificate.MasterKey.PublicKey = new byte[16 * 1024 * 1024];

        Assert.Throws<ArgumentException>(() => CertificateSerializer.Serialize(certificate));
        Assert.Throws<ArgumentException>(() => CertificateSerializer.GetSigningPayload(certificate, new()));
        var chain = new CertificateChain { Certificates = [certificate] };
        Assert.Throws<ArgumentException>(() => CertificateChainSerializer.Serialize(chain));
    }

    [Fact]
    public void CertificateAtSizeLimit_CanCreateSigningPayloadAndBeEmbeddedInChain()
    {
        const int maximumEncodedLength = 16 * 1024 * 1024;
        var certificate = new Certificate { Subject = "size boundary" };
        var baseLength = CertificateSerializer.Serialize(certificate).Length;
        certificate.MasterKey.PublicKey = new byte[maximumEncodedLength - baseLength];

        var encoded = CertificateSerializer.Serialize(certificate);
        var chain = new CertificateChain { Certificates = [certificate] };

        Assert.Equal(maximumEncodedLength, encoded.Length);
        Assert.NotEmpty(CertificateSerializer.GetSigningPayload(certificate, new()));
        Assert.Equal(certificate.MasterKey.PublicKey.Length, CertificateSerializer.Deserialize(encoded).MasterKey.PublicKey.Length);
        var decodedChain = CertificateChainSerializer.Deserialize(CertificateChainSerializer.Serialize(chain));
        Assert.Equal(certificate.MasterKey.PublicKey.Length, Assert.Single(decodedChain.Certificates).MasterKey.PublicKey.Length);
    }

    [Fact]
    public void Serialize_WithDuplicateOrdinalNames_ShouldReject()
    {
        var certificate = new Certificate
        {
            Subject = "duplicate",
            Extensions = new Dictionary<string, string>(ReferenceEqualityComparer.Instance)
            {
                [new string('a', 2)] = "first",
                [new string('a', 2)] = "second"
            }
        };

        Assert.Throws<ArgumentException>(() => CertificateSerializer.Serialize(certificate));
    }

    [Fact]
    public void Deserialize_WithOutOfOrderNames_ShouldReject()
    {
        var certificate = new Certificate
        {
            Subject = "order",
            Extensions = new Dictionary<string, string> { ["entry-a"] = "a", ["entry-b"] = "b" }
        };
        var encoded = CertificateSerializer.Serialize(certificate);
        var firstName = encoded.AsSpan().IndexOf("entry-a"u8);
        var secondName = encoded.AsSpan().IndexOf("entry-b"u8);
        encoded[firstName + "entry-"u8.Length] = (byte)'b';
        encoded[secondName + "entry-"u8.Length] = (byte)'a';

        Assert.Throws<FormatException>(() => CertificateSerializer.Deserialize(encoded));
    }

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
