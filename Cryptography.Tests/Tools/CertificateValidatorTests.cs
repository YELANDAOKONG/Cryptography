using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateValidatorTests
{
    [Fact]
    public void Validate_WithValidCertificate_ShouldSucceed()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");

        var result = CertificateValidator.Validate(certificate);

        Assert.True(result.IsValid, string.Join(Environment.NewLine, result.Errors));
    }

    [Fact]
    public void Validate_AfterCertificateTampering_ShouldRejectFingerprint()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");
        certificate.Subject = "tampered";

        var result = CertificateValidator.Validate(certificate);

        Assert.Contains(result.Errors, error => error.Code == "certificate.fingerprint");
    }

    [Fact]
    public void Validate_WithDuplicateKeyIdentifier_ShouldRejectKey()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject");
        var duplicate = CertificateSerializer.Deserialize(
            CertificateSerializer.Serialize(certificate)).MasterKey;
        certificate.SubKeys.Add(duplicate);
        CertificateFingerprint.Update(certificate);

        var result = CertificateValidator.Validate(certificate);

        Assert.Contains(result.Errors, error => error.Code == "key.id");
    }

    [Fact]
    public void Validate_WithLevelBelowMinusOne_ShouldRejectLevel()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("subject", level: -2);

        var result = CertificateValidator.Validate(certificate);

        Assert.Contains(result.Errors, error => error.Code == "certificate.level");
    }
}
