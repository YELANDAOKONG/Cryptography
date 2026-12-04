using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public sealed class KmacXof128 : KmacAlgorithmBase
{
    public KmacXof128() : this(null) { }

    public KmacXof128(byte[]? customizationString)
        : base(128, customizationString, "KMACXOF-128", extendableOutput: true)
    {
    }
}
