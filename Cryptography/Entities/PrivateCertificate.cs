using Cryptography.Entities;

namespace Cryptography.Entities;

/// <summary>
/// Represents a container for the private keys associated with a specific Certificate.
/// This structure mirrors the Certificate's hierarchy (Master Key + Subkeys).
/// </summary>
public class PrivateCertificate
{
    /// <summary>
    /// The Serial ID of the public Certificate this private set belongs to.
    /// </summary>
    public Guid CertificateId { get; set; }

    /// <summary>
    /// The private storage for the Master Key.
    /// MUST match the KeyId of the Certificate.MasterKey.
    /// </summary>
    public PrivateKeyStorage MasterKey { get; set; } = new();

    /// <summary>
    /// The private storage for the Subkeys.
    /// Each entry MUST match a KeyId in Certificate.SubKeys.
    /// </summary>
    public List<PrivateKeyStorage> SubKeys { get; set; } = [];

    /// <summary>
    /// Helper to find a specific private key by its ID.
    /// </summary>
    public PrivateKeyStorage? FindKey(Guid keyId)
    {
        if (MasterKey.KeyId == keyId) return MasterKey;
        return SubKeys.FirstOrDefault(k => k.KeyId == keyId);
    }
    
    /// <summary>
    /// Validates if this private certificate matches the structure of the provided public certificate.
    /// </summary>
    public bool Matches(Certificate publicCert)
    {
        if (CertificateId != publicCert.Serial) return false;
        if (MasterKey.KeyId != publicCert.MasterKey.KeyId) return false;
        
        // Note: It is valid for a PrivateCertificate to allow a subset of subkeys 
        // (e.g., stripped keys), so we don't necessarily enforce count equality.
        return true; 
    }
}