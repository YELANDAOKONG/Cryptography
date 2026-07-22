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
        if (MasterKey.KeyId == keyId)
        {
            return MasterKey;
        }

        return SubKeys.FirstOrDefault(key => key.KeyId == keyId);
    }
    
    /// <summary>
    /// Validates if this private certificate matches the structure of the provided public certificate.
    /// </summary>
    public bool Matches(Certificate publicCert)
    {
        ArgumentNullException.ThrowIfNull(publicCert);

        if (MasterKey is null
            || SubKeys is null
            || publicCert.MasterKey is null
            || publicCert.SubKeys is null
            || SubKeys.Any(key => key is null)
            || publicCert.SubKeys.Any(key => key is null)
            || CertificateId != publicCert.Serial
            || MasterKey.KeyId == Guid.Empty
            || MasterKey.KeyId != publicCert.MasterKey.KeyId)
        {
            return false;
        }

        var publicSubKeyIds = publicCert.SubKeys.Select(key => key.KeyId).ToHashSet();
        var privateSubKeyIds = new HashSet<Guid>();

        // A private certificate may intentionally contain only a subset of the
        // public subkeys, but every stored private key must map uniquely.
        return SubKeys.All(key =>
            key.KeyId != Guid.Empty
            && publicSubKeyIds.Contains(key.KeyId)
            && privateSubKeyIds.Add(key.KeyId));
    }
}
