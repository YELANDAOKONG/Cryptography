using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public class Kmac256 : KmacAlgorithmBase
{
    /// <summary>
    /// Initializes KMAC256 with no customization string.
    /// </summary>
    public Kmac256() : this(null) { }

    /// <summary>
    /// Initializes KMAC256 with a specific customization string (S).
    /// </summary>
    public Kmac256(byte[]? customizationString) 
        : base(256, customizationString, "KMAC-256", extendableOutput: false)
    { 
    }
}
