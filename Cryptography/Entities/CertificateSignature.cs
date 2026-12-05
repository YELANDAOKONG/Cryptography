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
    /// Identifies the subkey authorized by a subkey-binding signature.
    /// </summary>
    public Guid? TargetKeyId { get; set; }

    /// <summary>
    /// The issuer certificate fingerprint for certification and revocation.
    /// A subkey binding identifies its issuer through the signed master-key record.
    /// </summary>
    public byte[]? IssuerFingerprint { get; set; }

    /// <summary>
    /// The signature algorithm used (e.g., Ed25519, Rsa4096PssSha512).
    /// </summary>
    public SignatureAlgorithms Algorithm { get; set; }

    /// <summary>
    /// The raw binary signature data.
    /// </summary>
    public byte[] SignatureData { get; set; } = [];

    /// <summary>
    /// When this signature was created.
    /// </summary>
    public DateTimeOffset CreationTime { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// When this signature expires (if applicable).
    /// </summary>
    public DateTimeOffset? ExpirationTime { get; set; }
}
