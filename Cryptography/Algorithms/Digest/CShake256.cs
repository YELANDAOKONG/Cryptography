using Cryptography.Algorithms.Digest.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class CShake256 : ShakeAlgorithmBase
{
    /// <summary>
    /// Initializes a new instance of CShake256 with empty customization.
    /// </summary>
    public CShake256() : this(null, null) { }

    /// <summary>
    /// Initializes a new instance of CShake256 with custom parameters.
    /// </summary>
    /// <param name="functionName">NIST Function Name (N)</param>
    /// <param name="customization">Customization String (S)</param>
    public CShake256(byte[]? functionName, byte[]? customization) 
        : base(() => new CShakeDigest(256, functionName, customization), 64, "CSHAKE-256")
    { 
    }
}
