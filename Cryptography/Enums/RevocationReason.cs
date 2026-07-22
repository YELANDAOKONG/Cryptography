namespace Cryptography.Enums;

public enum RevocationReason
{
    /// <summary>
    /// No reason specified or unknown.
    /// </summary>
    Unspecified = 0,

    /// <summary>
    /// The private key material has been compromised or exposed.
    /// </summary>
    KeyCompromised = 1,

    /// <summary>
    /// The certificate or key has been superseded by a newer one.
    /// </summary>
    Superseded = 2,

    /// <summary>
    /// The certificate or key is no longer in use.
    /// </summary>
    NoLongerUsed = 3,

    /// <summary>
    /// The affiliation or identity information has changed.
    /// </summary>
    AffiliationChanged = 4
}