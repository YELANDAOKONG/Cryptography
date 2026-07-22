using Cryptography.Entities;
using Cryptography.Enums;

namespace Cryptography.Tests.Entities;

public class CertificateRevocationTests
{
    [Fact]
    public void Constructor_ShouldInitializeWithDefaults()
    {
        var revocation = new CertificateRevocation();

        Assert.NotEqual(Guid.Empty, revocation.Id);
        Assert.Equal(Guid.Empty, revocation.CertificateSerial);
        Assert.Equal(RevocationReason.Unspecified, revocation.Reason);
        Assert.Null(revocation.Explanation);
        Assert.True(revocation.RevocationTime <= DateTime.UtcNow);
        Assert.NotNull(revocation.RevocationSignature);
        Assert.Equal(SignatureType.Revocation, revocation.RevocationSignature.Type);
    }

    [Fact]
    public void Constructor_ShouldSetRevocationSignatureType()
    {
        var revocation = new CertificateRevocation
        {
            CertificateSerial = Guid.NewGuid(),
            Reason = RevocationReason.KeyCompromised,
            Explanation = "Key leaked",
            RevokerKeyId = Guid.NewGuid()
        };

        Assert.Equal(SignatureType.Revocation, revocation.RevocationSignature.Type);
        Assert.Equal("Key leaked", revocation.Explanation);
        Assert.Equal(RevocationReason.KeyCompromised, revocation.Reason);
    }

    [Fact]
    public void Properties_ShouldBeIndependentlySettable()
    {
        var id = Guid.NewGuid();
        var serial = Guid.NewGuid();
        var keyId = Guid.NewGuid();
        var time = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        var revocation = new CertificateRevocation
        {
            Id = id,
            CertificateSerial = serial,
            Reason = RevocationReason.Superseded,
            Explanation = "Replaced by new certificate",
            RevocationTime = time,
            RevokerKeyId = keyId,
            RevokerFingerprint = [0x01, 0x02, 0x03]
        };

        Assert.Equal(id, revocation.Id);
        Assert.Equal(serial, revocation.CertificateSerial);
        Assert.Equal(RevocationReason.Superseded, revocation.Reason);
        Assert.Equal("Replaced by new certificate", revocation.Explanation);
        Assert.Equal(time, revocation.RevocationTime);
        Assert.Equal(keyId, revocation.RevokerKeyId);
        Assert.Equal([0x01, 0x02, 0x03], revocation.RevokerFingerprint);
    }
}