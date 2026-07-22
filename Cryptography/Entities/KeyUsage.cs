namespace Cryptography.Entities;

[Flags]
public enum KeyUsage
{
    None = 0,

    /// <summary>
    /// Signs generic data, documents, or binaries.
    /// Corresponds to OpenPGP 'Sign' (S) and X.509 'digitalSignature'.
    /// </summary>
    Signature = 1 << 0,

    /// <summary>
    /// Signs other keys or certificates to vouch for their identity.
    /// This is the primary function of a Master Key (Root of Trust).
    /// Corresponds to OpenPGP 'Certify' (C) and X.509 'keyCertSign'.
    /// </summary>
    Certification = 1 << 1,

    /// <summary>
    /// Signs Certificate Revocation Lists (CRLs) to invalidate other keys.
    /// Corresponds to X.509 'cRLSign'.
    /// </summary>
    Revocation = 1 << 2,

    /// <summary>
    /// Encrypts data or wraps keys for confidentiality.
    /// Corresponds to OpenPGP 'Encrypt' (E) and X.509 'dataEncipherment'/'keyEncipherment'.
    /// </summary>
    Encryption = 1 << 3,

    /// <summary>
    /// Performs Key Agreement to derive a shared secret (e.g., ECDH).
    /// Corresponds to X.509 'keyAgreement'.
    /// </summary>
    Exchange = 1 << 4,

    /// <summary>
    /// Performs Key Encapsulation Mechanisms (e.g., ML-KEM/Kyber).
    /// Common in Post-Quantum Cryptography.
    /// </summary>
    Encapsulation = 1 << 5,

    /// <summary>
    /// Proves identity during connection handshakes (e.g., TLS, SSH, VPN).
    /// Corresponds to OpenPGP 'Authenticate' (A).
    /// </summary>
    Authentication = 1 << 6,

    /// <summary>
    /// Prevents the signer from denying the validity of a signature (Non-Repudiation).
    /// Used for legally binding contracts.
    /// Corresponds to X.509 'contentCommitment' (formerly nonRepudiation).
    /// </summary>
    Commitment = 1 << 7
}