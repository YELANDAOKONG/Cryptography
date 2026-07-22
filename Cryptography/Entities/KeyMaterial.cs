using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Entities;

/// <summary>
/// Represents the public portion of a cryptographic key.
/// Included inside the Certificate.
/// </summary>
public class KeyMaterial
{
    /// <summary>
    /// Unique identifier for this key pair.
    /// Used to link with the independent PrivateKeyStorage.
    /// </summary>
    public Guid KeyId { get; set; } = Guid.NewGuid();

    /// <summary>
    /// The fingerprint of the public key (e.g. SHA-256 hash of the public key bytes).
    /// </summary>
    public byte[] Fingerprint { get; set; } = [];

    /// <summary>
    /// The hash algorithm used to compute the fingerprint.
    /// </summary>
    public DigestAlgorithms FingerprintAlgorithm { get; set; } = DigestAlgorithms.Sha256;

    /// <summary>
    /// The creation time of the key pair.
    /// </summary>
    public DateTimeOffset CreationTime { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// The category of the algorithm (Signature, Exchange, Encapsulation).
    /// </summary>
    public AlgorithmType Type { get; set; }

    /// <summary>
    /// The specific algorithm identifier (e.g., "Ed25519", "MlKem768").
    /// </summary>
    public string AlgorithmIdentifier { get; set; } = string.Empty;

    /// <summary>
    /// Defines authorized operations for this key.
    /// </summary>
    public KeyUsage Usage { get; set; } = KeyUsage.None;

    /// <summary>
    /// The public key data in the encoding defined by the selected algorithm.
    /// </summary>
    public byte[] PublicKey { get; set; } = [];
    
    /// <summary>
    /// Helper to get the algorithm instance.
    /// </summary>
    public IAlgorithm GetAlgorithm() => AlgorithmFactory.GetAlgorithm(Type, AlgorithmIdentifier);
}
