using Cryptography.Algorithms.Derivation.Base;
using System.Text;

namespace Cryptography.Algorithms.Derivation;

public class Kmac128Kdf : KmacDerivationBase
{
    // Default customization string for KDF usage to separate it from standard MAC usage.
    // However, to keep it generic, we default to null unless specified.
    public Kmac128Kdf() : base(128, null, "KMAC-128-KDF") { }

    /// <summary>
    /// Initializes KMAC128 KDF with a specific customization string (S).
    /// Using a customization string is recommended for domain separation.
    /// </summary>
    public Kmac128Kdf(byte[] customizationString) : base(128, customizationString, "KMAC-128-KDF") { }
    
    public Kmac128Kdf(string customizationString) : base(128, System.Text.Encoding.UTF8.GetBytes(customizationString), "KMAC-128-KDF") { }
}