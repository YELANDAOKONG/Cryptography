using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public class Kmac128 : KmacAlgorithmBase
{
    /// <summary>
    /// Initializes KMAC128 with no customization string.
    /// </summary>
    public Kmac128() : this(null) { }

    /// <summary>
    /// Initializes KMAC128 with a specific customization string (S).
    /// </summary>
    public Kmac128(byte[]? customizationString) 
        : base(128, customizationString, "KMAC-128", extendableOutput: false)
    { 
    }
}
