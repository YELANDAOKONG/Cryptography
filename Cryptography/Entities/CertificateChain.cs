namespace Cryptography.Entities;

/// <summary>
/// Represents an ordered chain of certificates where each certificate
/// is signed by the next one in the chain, forming a trust path.
/// The last certificate in the chain is typically a self-signed root.
/// Validation logic is provided by CertificateTools.
/// </summary>
public class CertificateChain
{
    /// <summary>
    /// The certificates in the chain, ordered from target (index 0) to root (index N-1).
    /// </summary>
    public List<Certificate> Certificates { get; set; } = [];
}