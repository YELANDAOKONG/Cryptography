using System.Security.Cryptography;

using Cryptography.Enums;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateSignatureToolsTests
{
    [Fact]
    public void CreateAndVerify_ShouldRoundTrip()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("leaf");
        var (issuer, issuerPrivateKey) = CertificateTestData.CreateCertificate("issuer");

        try
        {
            var signature = CertificateSignatureTools.Create(
                certificate,
                issuer,
                issuer.MasterKey.KeyId,
                issuerPrivateKey);

            Assert.Equal(SignatureType.Certification, signature.Type);
            Assert.True(CertificateSignatureTools.Verify(certificate, signature, issuer));

            certificate.Subject = "tampered";
            Assert.False(CertificateSignatureTools.Verify(certificate, signature, issuer));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(issuerPrivateKey);
        }
    }

    [Fact]
    public void Create_WithMismatchedPrivateKey_ShouldThrow()
    {
        var (certificate, _) = CertificateTestData.CreateCertificate("leaf");
        var (issuer, _) = CertificateTestData.CreateCertificate("issuer");
        var (_, wrongPrivateKey) = CertificateTestData.CreateCertificate("other");

        try
        {
            Assert.Throws<CryptographicException>(() => CertificateSignatureTools.Create(
                certificate,
                issuer,
                issuer.MasterKey.KeyId,
                wrongPrivateKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrongPrivateKey);
        }
    }
}
