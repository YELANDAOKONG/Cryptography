using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Tests.Entities;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class CertificateRevocationToolsTests
{
    [Fact]
    public void CreateSignatureAndVerify_ShouldRoundTrip()
    {
        var (target, _) = CertificateTestData.CreateCertificate("target");
        var (revoker, revokerPrivateKey) = CertificateTestData.CreateCertificate("revoker");
        var revocation = new CertificateRevocation
        {
            CertificateSerial = target.Serial,
            Reason = RevocationReason.KeyCompromised
        };

        try
        {
            CertificateRevocationTools.CreateSignature(
                revocation,
                revoker,
                revoker.MasterKey.KeyId,
                revokerPrivateKey);

            Assert.True(CertificateRevocationTools.Verify(revocation, revoker));

            revocation.Reason = RevocationReason.Superseded;
            Assert.False(CertificateRevocationTools.Verify(revocation, revoker));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(revokerPrivateKey);
        }
    }

    [Fact]
    public void SerializeAndDeserialize_ShouldPreserveSignedRevocation()
    {
        var (target, _) = CertificateTestData.CreateCertificate("target");
        var (revoker, revokerPrivateKey) = CertificateTestData.CreateCertificate("revoker");
        var revocation = new CertificateRevocation
        {
            CertificateSerial = target.Serial,
            TargetKeyId = target.MasterKey.KeyId,
            Reason = RevocationReason.NoLongerUsed
        };

        try
        {
            CertificateRevocationTools.CreateSignature(
                revocation,
                revoker,
                revoker.MasterKey.KeyId,
                revokerPrivateKey);
            var decoded = CertificateRevocationSerializer.Deserialize(
                CertificateRevocationSerializer.Serialize(revocation));

            Assert.Equal(revocation.TargetKeyId, decoded.TargetKeyId);
            Assert.True(CertificateRevocationTools.Verify(decoded, revoker));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(revokerPrivateKey);
        }
    }
}
