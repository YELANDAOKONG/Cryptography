using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateChainValidatorTests
{
    [Fact]
    public void Validate_WithTrustedSignedChain_ShouldSucceed()
    {
        var (leaf, leafPrivateKey) = CertificateTestData.CreateCertificate("leaf");
        var (root, rootPrivateKey) = CertificateTestData.CreateCertificate("root", level: 1);

        try
        {
            Sign(leaf, root, rootPrivateKey);
            var chain = new CertificateChain { Certificates = [leaf, root] };

            var result = CertificateChainValidator.Validate(chain, root);

            Assert.True(result.IsValid, string.Join(Environment.NewLine, result.Errors));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leafPrivateKey);
            CryptographicOperations.ZeroMemory(rootPrivateKey);
        }
    }

    [Fact]
    public void Validate_WhenRootLevelIsZero_ShouldRejectSubordinate()
    {
        var (leaf, leafPrivateKey) = CertificateTestData.CreateCertificate("leaf");
        var (root, rootPrivateKey) = CertificateTestData.CreateCertificate("root", level: 0);

        try
        {
            Sign(leaf, root, rootPrivateKey);
            var chain = new CertificateChain { Certificates = [leaf, root] };

            var result = CertificateChainValidator.Validate(chain, root);

            Assert.Contains(result.Errors, error => error.Code == "chain.level");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leafPrivateKey);
            CryptographicOperations.ZeroMemory(rootPrivateKey);
        }
    }

    [Fact]
    public void Validate_WithIssuerRevocation_ShouldRejectCertificate()
    {
        var (leaf, leafPrivateKey) = CertificateTestData.CreateCertificate("leaf");
        var (root, rootPrivateKey) = CertificateTestData.CreateCertificate("root", level: 1);

        try
        {
            Sign(leaf, root, rootPrivateKey);
            var revocation = new CertificateRevocation
            {
                CertificateSerial = leaf.Serial,
                Reason = RevocationReason.KeyCompromised
            };
            CertificateRevocationTools.CreateSignature(
                revocation,
                root,
                root.MasterKey.KeyId,
                rootPrivateKey);
            var chain = new CertificateChain { Certificates = [leaf, root] };

            var result = CertificateChainValidator.Validate(chain, root, [revocation]);

            Assert.Contains(result.Errors, error => error.Code == "chain.revoked");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leafPrivateKey);
            CryptographicOperations.ZeroMemory(rootPrivateKey);
        }
    }

    [Fact]
    public void Validate_WithNonDirectRevocationAuthority_ShouldRejectRevocation()
    {
        var (leaf, leafPrivateKey) = CertificateTestData.CreateCertificate("leaf");
        var (intermediate, intermediatePrivateKey) = CertificateTestData.CreateCertificate("intermediate");
        var (root, rootPrivateKey) = CertificateTestData.CreateCertificate("root", level: 2);

        try
        {
            Sign(leaf, intermediate, intermediatePrivateKey);
            Sign(intermediate, root, rootPrivateKey);
            var revocation = new CertificateRevocation
            {
                CertificateSerial = leaf.Serial,
                Reason = RevocationReason.NoLongerUsed
            };
            CertificateRevocationTools.CreateSignature(
                revocation,
                root,
                root.MasterKey.KeyId,
                rootPrivateKey);
            var chain = new CertificateChain { Certificates = [leaf, intermediate, root] };

            var result = CertificateChainValidator.Validate(chain, root, [revocation]);

            Assert.Contains(result.Errors, error => error.Code == "chain.revocation-authority");
            Assert.DoesNotContain(result.Errors, error => error.Code == "chain.revoked");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leafPrivateKey);
            CryptographicOperations.ZeroMemory(intermediatePrivateKey);
            CryptographicOperations.ZeroMemory(rootPrivateKey);
        }
    }

    private static void Sign(Certificate certificate, Certificate issuer, byte[] issuerPrivateKey)
    {
        certificate.Signatures.Add(CertificateSignatureTools.Create(
            certificate,
            issuer,
            issuer.MasterKey.KeyId,
            issuerPrivateKey));
    }
}
