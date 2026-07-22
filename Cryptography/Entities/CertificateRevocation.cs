using Cryptography.Entities;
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
    public DateTime RevocationTime { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// The KeyId of the key that authorized this revocation.
    /// </summary>
    public Guid RevokerKeyId { get; set; }

    /// <summary>
    /// The fingerprint of the revoker's certificate (optional).
    /// </summary>
    public byte[]? RevokerFingerprint { get; set; }

    /// <summary>
    /// The cryptographic signature proving the revocation authority.
    /// </summary>
    public CertificateSignature RevocationSignature { get; set; } = new() { Type = SignatureType.Revocation };
}