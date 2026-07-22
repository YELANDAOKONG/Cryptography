using Cryptography.Enums;

namespace Cryptography.Entities;

/// <summary>
/// Represents the sensitive private key storage.
/// This entity should be stored separately from the Certificate.
/// </summary>
public class PrivateKeyStorage
{
    /// <summary>
    /// Links this private key to the corresponding Public Key (KeyMaterial).
    /// </summary>
    public Guid KeyId { get; set; }

    /// <summary>
    /// When this private key was last accessed or modified.
    /// </summary>
    public DateTime LastAccessed { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Indicates whether the KeyData is currently encrypted.
    /// </summary>
    public bool IsEncrypted { get; set; }

    /// <summary>
    /// The actual private key bytes.
    /// If IsEncrypted is true, this is the CipherText.
    /// If IsEncrypted is false, this is the PlainText.
    /// </summary>
    public byte[] KeyData { get; set; } = [];

    // --- Encryption Metadata (Flattened for easier access) ---

    /// <summary>
    /// The symmetric encryption algorithm used to wrap the private key (e.g., Aes256Gcm).
    /// Valid only if IsEncrypted is true.
    /// </summary>
    public EncryptionAlgorithms EncryptionAlgorithm { get; set; } = EncryptionAlgorithms.Aes256Gcm;

    /// <summary>
    /// The Key Derivation Function used to generate the encryption key from a password.
    /// </summary>
    public DerivationAlgorithms KdfAlgorithm { get; set; } = DerivationAlgorithms.Argon2Id;

    /// <summary>
    /// The Initialization Vector (IV) or Nonce used for encryption.
    /// </summary>
    public byte[] Iv { get; set; } = [];

    /// <summary>
    /// The random salt used in the KDF.
    /// </summary>
    public byte[] Salt { get; set; } = [];

    /// <summary>
    /// The Authentication Tag (for AEAD algorithms like GCM).
    /// </summary>
    public byte[]? Tag { get; set; }

    // /// <summary>
    // /// Iterations count for the KDF.
    // /// </summary>
    // public int KdfIterations { get; set; } = 3;
    //
    // /// <summary>
    // /// Memory size (in KB) for memory-hard KDFs like Argon2/Scrypt.
    // /// </summary>
    // public int KdfMemorySize { get; set; } = 65536;
}
