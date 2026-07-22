using Cryptography.Algorithms.Derivation.Base;
using System.Text;

namespace Cryptography.Algorithms.Derivation;

public class Kmac256Kdf : KmacDerivationBase
{
    public Kmac256Kdf() : base(256, null, "KMAC-256-KDF") { }

    /// <summary>
    /// Initializes KMAC256 KDF with a specific customization string (S).
    /// </summary>
    public Kmac256Kdf(byte[] customizationString) : base(256, customizationString, "KMAC-256-KDF") { }
    
    public Kmac256Kdf(string customizationString) : base(256, System.Text.Encoding.UTF8.GetBytes(customizationString), "KMAC-256-KDF") { }
}