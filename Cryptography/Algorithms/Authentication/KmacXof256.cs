using Cryptography.Algorithms.Authentication.Base;

namespace Cryptography.Algorithms.Authentication;

public sealed class KmacXof256 : KmacAlgorithmBase
{
    public KmacXof256() : this(null) { }

    public KmacXof256(byte[]? customizationString)
        : base(256, customizationString, "KMACXOF-256", extendableOutput: true)
    {
    }
}
