using Cryptography.Enums;

namespace Cryptography.Entities;

public class Certificate
{
    /// <summary>
    /// Certificate format version.
    /// </summary>
    public long Version { get; set; } = 1;

    /// <summary>
    /// Maximum number of subordinate certificates permitted below this
    /// certificate in a validated chain. A value of -1 disables this check.
    /// </summary>
    public long Level { get; set; } = -1;

    /// <summary>
    /// Unique serial number for the certificate entity.
    /// </summary>
    public Guid Serial { get; set; } = Guid.NewGuid();

    /// <summary>
    /// The primary identity associated with this certificate (Common Name / User ID).
    /// </summary>
    public string Subject { get; set; } = string.Empty;

    /// <summary>
    /// Optional title or role associated with the subject.
    /// </summary>
    public string? Title { get; set; }

    /// <summary>
    /// Optional link to a profile or policy.
    /// </summary>
    public string? Link { get; set; }

    /// <summary>
    /// Contact email for the subject.
    /// </summary>
    public string? Email { get; set; }

    /// <summary>
    /// Human-readable description.
    /// </summary>
    public string? Description { get; set; }

    /// <summary>
    /// The Master Key. This is the root of trust for this certificate.
    /// Ideally, this key MUST have <see cref="KeyUsage.Signature"/> capability 
    /// to sign the subkeys and bind the identity.
    /// </summary>
    public KeyMaterial MasterKey { get; set; } = new();

    /// <summary>
    /// A collection of subkeys bound to the master key.
    /// These are used for daily tasks like Encryption, Key Exchange, or Encapsulation (KEM).
    /// </summary>
    public List<KeyMaterial> SubKeys { get; set; } = [];

    /// <summary>
    /// A collection of signatures proving the validity of this certificate.
    /// </summary>
    public List<CertificateSignature> Signatures { get; set; } = [];

    /// <summary>
    /// Custom metadata extensions (e.g., OIDs, Policy flags).
    /// </summary>
    public Dictionary<string, string> Extensions { get; set; } = new();

    /// <summary>
    /// Arbitrary data storage attached to the certificate.
    /// </summary>
    public Dictionary<string, string> Data { get; set; } = new();
    
    /// <summary>
    /// When this certificate becomes valid.
    /// </summary>
    public DateTimeOffset ValidFrom { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// When this certificate expires.
    /// </summary>
    public DateTimeOffset ValidTo { get; set; } = DateTimeOffset.UtcNow.AddYears(2);
    
    /// <summary>
    /// The fingerprint of the canonical unsigned certificate payload.
    /// </summary>
    public byte[] Fingerprint { get; set; } = [];

    /// <summary>
    /// The hash algorithm used to compute the fingerprint.
    /// </summary>
    public DigestAlgorithms FingerprintAlgorithm { get; set; } = DigestAlgorithms.Sha256;

    /// <summary>
    /// Helper to find a specific key by its ID (searches Master and Subkeys).
    /// </summary>
    public KeyMaterial? FindKey(Guid keyId)
    {
        if (MasterKey.KeyId == keyId)
        {
            return MasterKey;
        }

        return SubKeys.FirstOrDefault(key => key.KeyId == keyId);
    }

    internal KeyMaterial? FindUniqueSubkey(Guid? keyId)
    {
        if (keyId is null || keyId == Guid.Empty || keyId == MasterKey.KeyId)
        {
            return null;
        }

        KeyMaterial? match = null;
        foreach (var subkey in SubKeys)
        {
            if (subkey?.KeyId == keyId)
            {
                if (match is not null)
                {
                    return null;
                }

                match = subkey;
            }
        }

        return match;
    }

    /// <summary>
    /// Helper to find keys suitable for a specific usage.
    /// </summary>
    public IEnumerable<KeyMaterial> GetKeysForUsage(KeyUsage usage)
    {
        if (MasterKey.Usage.HasFlag(usage))
        {
            yield return MasterKey;
        }

        foreach (var subKey in SubKeys)
        {
            if (subKey.Usage.HasFlag(usage))
            {
                yield return subKey;
            }
        }
    }

    /// <summary>
    /// Checks if this certificate is currently valid (not expired).
    /// </summary>
    public bool IsValid => IsValidAt(DateTimeOffset.UtcNow);

    public bool IsValidAt(DateTimeOffset validationTime) =>
        ValidFrom <= validationTime && ValidTo >= validationTime;
}
