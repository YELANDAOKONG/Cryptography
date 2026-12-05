namespace Cryptography.Entities;

/// <summary>
/// Stores the private key associated with a public key in a certificate.
/// </summary>
public class PrivateKeyStorage
{
    public Guid KeyId { get; set; }

    public DateTimeOffset LastAccessed { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// The plaintext key, or authenticated ciphertext when encryption metadata is present.
    /// </summary>
    public byte[] KeyData { get; set; } = [];

    public PrivateKeyEncryption? Encryption { get; set; }

    public bool IsEncrypted => Encryption is not null;
}
