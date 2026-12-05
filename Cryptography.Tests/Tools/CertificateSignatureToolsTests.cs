using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateSignatureToolsTests
{
    [Fact]
    public void CreateSubkeyBinding_OnlyAuthorizesTheSpecifiedSubkey()
    {
        var (certificate, masterPrivateKey) = CertificateTestData.CreateCertificate("owner");
        var (first, firstPrivateKey) = CertificateTestData.CreateCertificate("first");
        var (second, secondPrivateKey) = CertificateTestData.CreateCertificate("second");
        certificate.SubKeys = [first.MasterKey, second.MasterKey];

        try
        {
            var signature = CertificateSignatureTools.CreateSubkeyBinding(
                certificate, first.MasterKey.KeyId, masterPrivateKey);
            certificate.Signatures.Add(signature);
            var decoded = CertificateSerializer.Deserialize(CertificateSerializer.Serialize(certificate));
            var binding = Assert.Single(decoded.Signatures);

            Assert.Equal(first.MasterKey.KeyId, binding.TargetKeyId);
            Assert.True(CertificateValidator.Validate(decoded).IsValid);
            Assert.True(CertificateSignatureTools.VerifySubkeyBinding(decoded, binding));
            Assert.False(CertificateSignatureTools.Verify(decoded, binding, decoded));
            Assert.Throws<CryptographicException>(() => CertificateSignatureTools.CreateSubkeyBinding(
                decoded, second.MasterKey.KeyId, firstPrivateKey));

            binding.TargetKeyId = second.MasterKey.KeyId;
            Assert.False(CertificateSignatureTools.VerifySubkeyBinding(decoded, binding));
            binding.TargetKeyId = first.MasterKey.KeyId;
            decoded.SubKeys[0].Usage = KeyUsage.Signature;
            Assert.False(CertificateSignatureTools.VerifySubkeyBinding(decoded, binding));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterPrivateKey);
            CryptographicOperations.ZeroMemory(firstPrivateKey);
            CryptographicOperations.ZeroMemory(secondPrivateKey);
        }
    }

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
