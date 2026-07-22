using Cryptography.Enums;

namespace Cryptography.Entities;

public class CertificateRevocation
{
    /// <summary>
    /// Unique identifier for this revocation entry.
    /// </summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// The serial number of the certificate being revoked.
    /// </summary>
    public Guid CertificateSerial { get; set; }

    /// <summary>
    /// Optionally identifies a single key within the certificate. A null value
    /// revokes the entire certificate.
    /// </summary>
    public Guid? TargetKeyId { get; set; }

    /// <summary>
    /// The reason for revocation.
    /// </summary>
    public RevocationReason Reason { get; set; }

    /// <summary>
    /// Human-readable explanation of the revocation.
    /// </summary>
    public string? Explanation { get; set; }

    /// <summary>
    /// When this revocation was created.
    /// </summary>
    public DateTimeOffset RevocationTime { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// The cryptographic signature proving the revocation authority.
    /// </summary>
    public CertificateSignature RevocationSignature { get; set; } = new() { Type = SignatureType.Revocation };
}
