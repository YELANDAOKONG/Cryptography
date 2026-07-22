using Cryptography.Algorithms.Digest.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class CShake128 : ShakeAlgorithmBase
{
    /// <summary>
    /// Initializes a new instance of CShake128 with empty customization.
    /// </summary>
    public CShake128() : this(null, null) { }

    /// <summary>
    /// Initializes a new instance of CShake128 with custom parameters.
    /// </summary>
    /// <param name="functionName">NIST Function Name (N)</param>
    /// <param name="customization">Customization String (S)</param>
    public CShake128(byte[]? functionName, byte[]? customization) 
        : base(() => new CShakeDigest(128, functionName, customization), 32, "CSHAKE-128")
    { 
    }
}
