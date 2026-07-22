namespace Cryptography.Enums;

public enum SignatureType
{
    /// <summary>
    /// Signature over arbitrary data (documents, binaries, etc.).
    /// </summary>
    DataSignature,

    /// <summary>
    /// Certification signature that binds an identity to a certificate.
    /// Used when one certificate vouches for another.
    /// </summary>
    Certification,

    /// <summary>
    /// Signature by a master key that authorizes a subkey for use.
    /// </summary>
    SubkeyBinding,

    /// <summary>
    /// Signature that revokes a certificate or a key.
    /// </summary>
    Revocation,

    /// <summary>
    /// Standard data signature used during handshake and key-exchange phases
    /// to prove possession of the private key (e.g., TLS/SSH authentication).
    /// </summary>
    Authentication
}