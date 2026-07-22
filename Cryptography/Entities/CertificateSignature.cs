using Cryptography.Enums;

namespace Cryptography.Entities;

public class CertificateSignature
{
    /// <summary>
    /// The unique ID of the signature entry.
    /// </summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// The purpose of this signature (certification, data, revocation, etc.).
    /// </summary>
    public SignatureType Type { get; set; } = SignatureType.Certification;
    
    /// <summary>
    /// The Serial ID of the certificate that owns the IssuerKeyId.
    /// </summary>
    public Guid IssuerCertificateId { get; set; }

    /// <summary>
    /// The ID of the key that created this signature (Issuer).
    /// </summary>
    public Guid IssuerKeyId { get; set; }

    /// <summary>
    /// The fingerprint/identifier of the issuer certificate (optional).
    /// </summary>
    public byte[]? IssuerFingerprint { get; set; }

    /// <summary>
    /// The signature algorithm used (e.g., Ed25519, Rsa4096PssSha512).
    /// </summary>
    public SignatureAlgorithms Algorithm { get; set; }

    /// <summary>
    /// The digest algorithm used before signing (e.g., Sha512).
    /// </summary>
    public DigestAlgorithms Digest { get; set; }

    /// <summary>
    /// The raw binary signature data.
    /// </summary>
    public byte[] SignatureData { get; set; } = [];

    /// <summary>
    /// When this signature was created.
    /// </summary>
    public DateTime CreationTime { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// When this signature expires (if applicable).
    /// </summary>
    public DateTime? ExpirationTime { get; set; }
}